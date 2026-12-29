# netbox_sync.py: runs INSIDE the NetBox container (manage.py nbshell), started by netbox-sync.yml.
# Reads /tmp/netbox-sync.json (facts Ansible gathered from each guest, plus Proxmox sizes and
# power state from pve-exporter via Prometheus) and updates NetBox:
# VM record (role, platform, vCPUs, memory, disk, status), interfaces, MAC addresses, IPs, primary IP.
# Rules: never renames or deletes anything; never moves an IP that belongs to another object
# (it reports a conflict instead); in dry-run mode every change is rolled back.
import ipaddress, json
from decimal import Decimal
from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.utils.text import slugify
from dcim.models import DeviceRole, MACAddress, Platform, Site
from extras.models import Tag
from ipam.models import IPAddress
from virtualization.models import Cluster, VirtualMachine, VMInterface

data = json.load(open('/tmp/netbox-sync.json'))
DRY = bool(data.get('dry_run'))
changes, conflicts = [], []
SKIP = ('lo', 'docker', 'br-', 'veth', 'virbr', 'tailscale', 'vxlan', 'cali', 'flannel', 'cni', 'tunl')
LAN = ipaddress.ip_network('10.0.0.0/16')

# Proxmox view (pve-exporter): name -> sizes and power state. Proxmox is the truth for sizing,
# because a guest's own view is smaller (kernel reserve, filesystem overhead, lxcfs CPU count).
def series(q):
    return {r['metric']['id']: float(r['value'][1]) for r in data.get('pve', {}).get(q, [])}
mem, disk, cpu, up = (series(q) for q in ('pve_memory_size_bytes', 'pve_disk_size_bytes', 'pve_cpu_usage_limit', 'pve_up'))
pve = {}
for r in data.get('pve', {}).get('pve_guest_info', []):
    m = r['metric']; gid = m['id']; lxc = m.get('type') == 'lxc'
    d = disk.get(gid)
    pve[m['name']] = {
        'role': 'LXC Container' if lxc else 'VM',
        'vcpus': cpu.get(gid),
        'memory_mb': int(mem[gid] / 1048576) if gid in mem else None,
        # LXC disks are reported as filesystem size: round to the whole GB Proxmox allocated
        'disk_mb': (int(round(d / 1073741824)) * 1024 if lxc else int(d / 1048576)) if d else None,
        'status': 'active' if up.get(gid) == 1 else 'offline'}

def apply_sizes(vm, name, p, g):
    upd(vm, 'role', DeviceRole.objects.filter(name=p.get('role') or g.get('role')).first(), name)
    v = p.get('vcpus') or g.get('vcpus')
    upd(vm, 'vcpus', Decimal(str(v)).quantize(Decimal('0.01')) if v else None, name)
    upd(vm, 'memory', p.get('memory_mb') or g.get('memory_mb'), name)
    upd(vm, 'disk', p.get('disk_mb') or g.get('disk_mb'), name)
    upd(vm, 'status', p.get('status', 'active'), name)

class Rollback(Exception):
    pass

def upd(obj, field, value, label):
    if value is not None and getattr(obj, field) != value:
        changes.append('%s: %s %s -> %s' % (label, field, getattr(obj, field), value))
        setattr(obj, field, value)
        return True
    return False

try:
    with transaction.atomic():
        cluster = Cluster.objects.get(name=data['cluster'])
        site = Site.objects.get(name=data['site'])
        tag, _ = Tag.objects.get_or_create(slug='ansible-sync', defaults={
            'name': 'ansible-sync', 'color': '2196f3', 'description': 'Kept up to date by netbox-sync.yml'})
        vmif_ct = ContentType.objects.get_for_model(VMInterface)
        seen = set()
        for g in data['guests']:
            name = g['name']; seen.add(name)
            vm = VirtualMachine.objects.filter(name=name).first()
            if vm is None:
                vm = VirtualMachine(name=name, cluster=cluster, site=site, status='active')
                changes.append('%s: created' % name)
            plat = None
            if g.get('platform'):
                plat = Platform.objects.filter(name=g['platform']).first()
                if plat is None:
                    plat = Platform.objects.create(name=g['platform'], slug=slugify(g['platform']))
                    changes.append('platform created: %s' % g['platform'])
            upd(vm, 'platform', plat, name)
            apply_sizes(vm, name, pve.get(name, {}), g)
            vm.save()
            if 'ansible-sync' not in vm.tags.names():
                vm.tags.add(tag)
            primary = (g.get('primary_ip') or '').split('/')[0]
            for nic in g.get('interfaces', []):
                dev = nic.get('device', '')
                v4 = nic.get('ipv4') or {}
                if not dev or dev.startswith(SKIP) or not v4.get('address'):
                    continue
                if ipaddress.ip_address(v4['address']) not in LAN:
                    continue
                iface = VMInterface.objects.filter(virtual_machine=vm, name=dev).first()
                if iface is None:
                    iface = VMInterface.objects.create(virtual_machine=vm, name=dev, enabled=True)
                    changes.append('%s: interface %s created' % (name, dev))
                mac = (nic.get('macaddress') or '').upper()
                if mac and iface.primary_mac_address is None:
                    m = MACAddress.objects.filter(mac_address=mac, assigned_object_type=vmif_ct, assigned_object_id=iface.pk).first()
                    if m is None:
                        m = MACAddress.objects.create(mac_address=mac, assigned_object_type=vmif_ct, assigned_object_id=iface.pk)
                    iface.primary_mac_address = m
                    iface.save()
                    changes.append('%s: %s MAC %s' % (name, dev, mac))
                cidr = '%s/%s' % (v4['address'], v4.get('prefix', '24'))
                ip = IPAddress.objects.filter(address__net_host=v4['address']).first()
                if ip is None:
                    ip = IPAddress.objects.create(address=cidr, status='active', assigned_object=iface)
                    changes.append('%s: IP %s created on %s' % (name, cidr, dev))
                elif ip.assigned_object is None:
                    ip.assigned_object = iface; ip.save()
                    changes.append('%s: IP %s assigned to %s' % (name, cidr, dev))
                elif ip.assigned_object != iface:
                    owner = ip.assigned_object
                    conflicts.append('%s: %s already belongs to %s %s, left alone' % (name, cidr, getattr(owner, 'parent_object', ''), owner))
                    continue
                if v4['address'] == primary and vm.primary_ip4_id != ip.pk:
                    upd(vm, 'primary_ip4', ip, name)
                    vm.save()
        # Guests Ansible cannot log in to (e.g. a VM that is switched off): sizes and power state only
        for name, p in pve.items():
            if name in seen:
                continue
            vm = VirtualMachine.objects.filter(name=name).first()
            if vm is None:
                conflicts.append('%s: in Proxmox but not in NetBox (add it, or add it to netbox_static_vms)' % name)
                continue
            seen.add(name)
            apply_sizes(vm, name, p, {})
            vm.save()
        not_found = list(VirtualMachine.objects.filter(cluster=cluster).exclude(name__in=seen).values_list('name', flat=True))
        if DRY:
            raise Rollback()
except Rollback:
    pass
print('NBSYNC ' + json.dumps({'dry_run': DRY, 'changes': changes, 'conflicts': conflicts, 'not_in_facts': not_found}))

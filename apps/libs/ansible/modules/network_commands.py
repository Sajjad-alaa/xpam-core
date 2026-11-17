#!/usr/bin/python

from __future__ import absolute_import, division, print_function

__metaclass__ = type


DOCUMENTATION = '''
---
module: network_commands
short_description: Read-only commands on firewalls, routers and switches (XPAM Automation library)
description:
    - Signs in with XPAM's device drivers (vendor detection, enable/super, paging) and runs the commands given for
      the device's vendor; returns their output.
    - FortiGate, Palo Alto, Cisco IOS/IOS-XE, Cisco ASA, Cisco NX-OS, Juniper, Huawei and H3C.
options:
  commands:
    description: Commands per vendor ({"cisco_ios": ["show version"], ...}); "*" for every vendor. "@accounts"
      lists the local accounts with the driver.
    required: true
    type: dict
'''

from ansible.module_utils.basic import AnsibleModule

from libs.ansible.modules_utils.network_device import (
    DeviceError, gateway_from_args, redact, session, vendor_from_name
)


def credentials(p):
    if p['become'] and p['become_user']:
        return (p['become_user'], p['become_password'] or '', p['become_private_key_path'],
                p['login_password'] or '')
    key = p['login_private_key_path'] if p['login_secret_type'] == 'ssh_key' else None
    return p['login_user'], p['login_password'] or '', key, p['enable_password'] or p['login_password'] or ''


def main():
    module = AnsibleModule(argument_spec=dict(
        login_host=dict(type='str', required=True),
        login_port=dict(type='int', default=22),
        login_user=dict(type='str', required=True),
        login_password=dict(type='str', default='', no_log=True),
        login_secret_type=dict(type='str', default='password'),
        login_private_key_path=dict(type='str', default=None, no_log=True),
        become=dict(type='bool', default=False),
        become_user=dict(type='str', default=''),
        become_password=dict(type='str', default='', no_log=True),
        become_private_key_path=dict(type='str', default=None, no_log=True),
        enable_password=dict(type='str', default='', no_log=True),
        gateway_args=dict(type='str', default='', no_log=True),
        vendor=dict(type='str', default='auto'),
        platform=dict(type='str', default=''),
        commands=dict(type='dict', required=True),
        timeout=dict(type='int', default=30),
    ), supports_check_mode=True)
    p = module.params
    user, password, key, enable = credentials(p)
    vendor = p['vendor'] if p['vendor'] not in ('', 'auto') else (vendor_from_name(p['platform']) or 'auto')
    secrets = (password, enable)
    try:
        with session(vendor, p['login_host'], p['login_port'], user, password, key_file=key, enable_password=enable,
                     gateway=gateway_from_args(p['gateway_args']), timeout=p['timeout']) as dev:
            commands = p['commands'].get(dev.vendor) or p['commands'].get('*')
            if not commands:
                module.fail_json(msg='This automation has no commands for %s devices' % dev.vendor, vendor=dev.vendor)
            parts = []
            for command in commands:
                if command == '@accounts':
                    lines = ['%-24s %-10s %s' % (u['username'], u.get('role') or '', u.get('raw_role') or '')
                             for u in dev.list_users()]
                    parts.append('== local accounts\n' + '\n'.join(lines))
                    continue
                out = dev.show(command, read_timeout=max(60, p['timeout'] * 4))
                parts.append('== %s\n%s' % (command, out.rstrip()))
            module.exit_json(changed=False, vendor=dev.vendor, rc=0,
                             stdout=redact('\n\n'.join(parts), *secrets))
    except DeviceError as e:
        module.fail_json(msg=redact(e, *secrets), rc=1)
    except Exception as e:
        module.fail_json(msg=redact('%s: %s' % (e.__class__.__name__, e), *secrets)[:1000], rc=1)


if __name__ == '__main__':
    main()

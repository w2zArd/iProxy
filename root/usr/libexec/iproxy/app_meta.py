"""Release identity shared by the service, subscription and health clients."""
VERSION = '2.2.2-r1'
USER_AGENT = 'iProxy/' + VERSION.partition('-')[0]


def runtime_name(role, ident):
    # Runtime proxy name only. Pinned choices and limits use the stable resource ID.
    return 'IPROXY_' + role.upper() + '_' + ident

# Emitted only into the full SSO installer, after setup of its private workshop.
def commission_customer_writer(frappe, require, existing):
    import os
    import uuid
    from frappe.permissions import add_permission, update_permission_property

    subject = os.environ['ERP_CUSTOMER_WRITER_SUB']
    login = 'deskwriter'
    email = login + '@p0.home.arpa'
    role = 'P0v3 Customer Creator'
    def original_uuid(value):
        try:
            parsed = uuid.UUID(value)
        except (TypeError, ValueError, AttributeError):
            return False
        return parsed.version == 4 and str(parsed) == value

    owner = os.environ.get('ERP_OWNER_SUB')
    visitor = os.environ.get('ERP_VISITOR_SUB')
    require(os.environ.get('ERP_DESK_FIXTURE') == 'workshop-v1' and
            all(original_uuid(value) for value in (owner, visitor, subject)) and
            len({owner, visitor, subject}) == 3 and len(existing) == 2 and
            [s for s, _ in existing] == [owner, visitor] and
            len({email, *(n for _, n in existing)}) == 3,
            'Invalid original Customer writer binding')
    require(not frappe.db.exists('Role', role) and not frappe.db.exists('User', email) and
            not frappe.db.exists('User', {'username': login}), 'Existing Customer writer retained')
    allowed = {'Customer': ('read', 'create'), 'Company': ('read',),
               'Customer Group': ('read',), 'Territory': ('read',)}
    frappe.get_doc({'doctype': 'Role', 'role_name': role, 'desk_access': 1}).insert(ignore_permissions=True)
    for dt in allowed:
        add_permission(dt, role, ptype='read')
    update_permission_property('Customer', role, 0, 'create', 1)
    user = frappe.get_doc({'doctype': 'User', 'username': login, 'email': email, 'first_name': login,
                           'user_type': 'System User', 'enabled': 1, 'send_welcome_email': 0})
    user.flags.no_welcome_mail = True
    user.append('roles', {'role': role})
    user.insert(ignore_permissions=True)
    frappe.clear_cache(user=email)
    actual = set(frappe.get_roles(email))
    require(user.name == email and role in actual and actual <= {role, 'All', 'Guest', 'Desk User'},
            'Unexpected Customer writer role')
    for dt in (*allowed, 'Journal Entry', 'GL Entry', 'Account'):
        for perm in ('read', 'create', 'write', 'submit', 'delete', 'cancel', 'amend'):
            require(bool(frappe.has_permission(dt, perm, user=email, throw=False)) == (perm in allowed.get(dt, ())),
                    'Unexpected Customer writer permission')
    return subject, email

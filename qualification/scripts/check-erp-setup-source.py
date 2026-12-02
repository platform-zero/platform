#!/usr/bin/python3
"""Read and check exact ERP1 source excerpts as data; never import or run Frappe."""
import ast
import hashlib
from pathlib import Path
import sys

PINS = {
    'frappe_setup_wizard.py': 'd691402665b4b11784d01a3872cbf2379c0b1b35f1c0479475ab0fbbd07e74a0',
    'erpnext_setup_wizard.py': '019b616ee019e8e32792d8d09e1c532354e3059395a99f2329d2f02d54879392',
    'erpnext_install_fixtures.py': '9c0685bf2396cb4db569f54a3bb39ce8f2dcf5c5874340ca32ae6a707763091a',
    'erpnext_hooks.py': '6ac66d51ac843f8670021ba275a70034f4b5aaebb0eb09847673cd3a2905a5c5',
    'frappe_installed_applications.py': '30043c49c0b6c06443926a88cf7c07fff8bcfc98d613169f5a81c3300e1608de',
}


def need(ok):
    if not ok:
        raise ValueError('unexpected ERP1 native setup declarations')


def declaration(tree, name):
    matches = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
    need(len(matches) == 1)
    return matches[0]


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return dotted(node.value) + '.' + node.attr
    return ''


def calls(node):
    return {dotted(x.func) for x in ast.walk(node) if isinstance(x, ast.Call)}


def literals(node):
    return [x.value for x in ast.walk(node) if isinstance(x, ast.Constant)]


def inspect(root):
    need(root.is_dir() and root.resolve() == root)
    all_sources = {}
    for name, pin in PINS.items():
        entry = root/name
        need(entry.resolve() == entry and entry.is_file() and 0 < entry.stat().st_size <= 150_000)
        raw = entry.read_bytes()
        need(hashlib.sha256(raw).hexdigest() == pin)
        all_sources[name] = ast.parse(raw)
    erp = all_sources['erpnext_setup_wizard.py']
    frappe = all_sources['frappe_setup_wizard.py']
    setup = declaration(frappe, 'setup_complete')
    # A native reply is insufficient: early success or asynchronous submission
    # is possible, and ERP stages can skip creation on an existing Company.
    need({'frappe.is_setup_complete','process_setup_stages.enqueue','process_setup_stages'} <= calls(setup))
    need({'ok','registered'} <= set(literals(setup)))
    need('select name from tabCompany' in literals(declaration(erp,'get_setup_stages')))
    programmatic=declaration(erp,'setup_complete')
    need([dotted(e.value.func) for e in programmatic.body if isinstance(e,ast.Expr) and isinstance(e.value,ast.Call)] ==
         ['stage_fixtures','setup_company','setup_defaults','fin'])
    fixtures=all_sources['erpnext_install_fixtures.py']
    create=literals(declaration(fixtures,'install_company'))
    need(create.index('Fiscal Year') < create.index('Company') and {'chart_of_accounts','year_start_date','year_end_date'} <= set(create))
    need({'Standard Buying','Standard Selling'} <= set(literals(declaration(fixtures,'install_defaults'))))
    need({'has_setup_wizard','is_setup_complete'} <= set(literals(declaration(all_sources['frappe_installed_applications.py'],
                                                                          'get_setup_wizard_completed_apps'))))
    need('erpnext.setup.setup_wizard.setup_wizard.get_setup_stages' in literals(all_sources['erpnext_hooks.py']))
    return hashlib.sha256(''.join(f'{PINS[n]}  {n}\n' for n in sorted(PINS)).encode()).hexdigest()


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('usage: check-erp-setup-source.py DIRECTORY_OF_VERIFIED_EXCERPTS')
    try:
        digest=inspect(Path(sys.argv[1]).absolute())
    except (OSError,ValueError,TypeError,SyntaxError):
        sys.exit('ERP1 setup source check refused; no setup or admission')
    print(f'ERP1 native setup source SHA-256 {digest}; direct Company helper is not complete setup evidence')

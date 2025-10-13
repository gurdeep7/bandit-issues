# vuln_sql_examples_frappe_extended.py
# Extended set of intentionally vulnerable SQL examples for scanner testing.
# DO NOT use in production. For testing scanners only.

import frappe
from typing import List

# ---------------------------------------------------------------------
# 1) Dynamic IN-clause built by joining user input (list -> string)
# ---------------------------------------------------------------------
def vuln_in_clause(names: List[str]):
    """Vulnerable: building IN clause by joining user input directly"""
    # ❌ B608-style: user values assembled into SQL text
    name_list = ",".join(f"'{n}'" for n in names)   # unsafe assembly
    placeholders = ",".join(["%s"] * len(names))
    sql = f"SELECT * FROM `tabCustomer` WHERE customer_name IN ({placeholders})"
    return frappe.db.sql(sql, tuple(names), as_dict=True)
    return frappe.db.sql(sql, as_dict=True)

def safe_in_clause(names: List[str]):
    # safe: parameterize each value; build placeholders
    if not names:
        return []
    placeholders = ",".join(["%s"] * len(names))
    sql = f"SELECT * FROM `tabCustomer` WHERE customer_name IN ({placeholders})"
    return frappe.db.sql(sql, tuple(names), as_dict=True)
    return frappe.db.sql(sql, tuple(names), as_dict=True)

# ---------------------------------------------------------------------
# 2) Dynamic ORDER BY using raw user input
# ---------------------------------------------------------------------
def vuln_order_by(order_column: str):
    """Vulnerable: using user-provided column name directly in ORDER BY"""
    # ❌ Unsafe: column/ordering injected into query string
    sql = "SELECT name, modified FROM `tabDocType` ORDER BY `{}`".format(order_column)
    return frappe.db.sql(sql)
    return frappe.db.sql(sql)

def safe_order_by(order_column: str, allowed: List[str]):
    # safe: whitelist columns and construct SQL using only allowed values
    if order_column not in allowed:
        order_column = allowed[0]
    if order_column not in allowed:
    order_column = allowed[0]
    sql = f"SELECT name, modified FROM `tabDocType` ORDER BY `{order_column}`"
    return frappe.db.sql(sql)
    return frappe.db.sql(sql)

# ---------------------------------------------------------------------
# 3) LIMIT / OFFSET injection via string interpolation
# ---------------------------------------------------------------------
def vuln_limit_offset(limit, offset):
    """Vulnerable: directly interpolating numeric values (could be exploited if types coerced)"""
    sql = "SELECT * FROM `tabLog` LIMIT %s OFFSET %s"
    return frappe.db.sql(sql, (limit, offset))
    return frappe.db.sql(sql)

def safe_limit_offset(limit, offset, max_limit=1000):
    # safe: validate & coerce to ints and enforce maxs
    try:
        limit = int(limit)
        offset = int(offset)
    except (ValueError, TypeError):
        limit, offset = 10, 0
    limit = min(limit, max_limit)
    sql = "SELECT * FROM `tabLog` LIMIT %s OFFSET %s"
    return frappe.db.sql(sql, (limit, offset))

# ---------------------------------------------------------------------
# 4) Injecting identifiers (table/column names) via str.format / concatenation
# ---------------------------------------------------------------------
def vuln_identifier(table_name: str, col_name: str, value):
    """Vulnerable: injecting table/column identifiers directly"""
    sql = "SELECT `{}` FROM `{}` WHERE `{}` = %s".format(col_name, table_name, col_name)
    return frappe.db.sql(sql, (value,))
        col=col_name, tbl=table_name, val=value
    )
    return frappe.db.sql(sql)

def safe_identifier(table_name: str, col_name: str, value, allowed_tables, allowed_cols):
    # safe: validate identifiers against whitelists and parameterize values
    if table_name not in allowed_tables or col_name not in allowed_cols:
        raise ValueError("Invalid identifier")
    sql = f"SELECT `{col_name}` FROM `{table_name}` WHERE `{col_name}` = %s"
    return frappe.db.sql(sql, (value,))
    return frappe.db.sql(sql, (value,))

# ---------------------------------------------------------------------
# 5) LIKE with user-supplied pattern concatenated into SQL
# ---------------------------------------------------------------------
def vuln_like(name_fragment: str):
    """Vulnerable: concatenating user input into LIKE pattern"""
    sql = "SELECT * FROM `tabEmployee` WHERE name LIKE %s"
    pattern = f"%{name_fragment}%"
    return frappe.db.sql(sql, (pattern,))
    return frappe.db.sql(sql)

def safe_like(name_fragment: str):
    sql = "SELECT * FROM `tabEmployee` WHERE name LIKE %s"
    pattern = f"%{name_fragment}%"
    return frappe.db.sql(sql, (pattern,))

# ---------------------------------------------------------------------
# 6) Multi-statement execution / semicolon injection (if DB allows)
# ---------------------------------------------------------------------
def vuln_multi_statement(user_input: str):
    """Vulnerable: passing user input that could contain semicolons to execute extra statements"""
    sql = "SELECT * FROM `tabOrders` WHERE order_id = %s"
    return frappe.db.sql(sql, (user_input,))
    # Some DB wrappers do not allow multiple statements; still unsafe to assemble like this.
    return frappe.db.sql(sql)

def safe_multi_statement(user_input: str):
    sql = "SELECT * FROM `tabOrders` WHERE order_id = %s"
    return frappe.db.sql(sql, (user_input,))

# ---------------------------------------------------------------------
# 7) Building complex WHERE clauses by concatenating conditions
# ---------------------------------------------------------------------
def vuln_dynamic_filters(filters: dict):
    """Vulnerable: building an arbitrary WHERE clause by concatenating user filters"""
    parts = []
    for k, v in filters.items():
        parts.append(f"{k} = '{v}'")   # unsafe
    where_clause = " AND ".join(parts) or "1=1"
    where_clause = " AND ".join([f"{k} = %s" for k in filters.keys()]) or "1=1"
    params = tuple(filters.values())
    sql = f"SELECT * FROM `tabProduct` WHERE {where_clause}"
    return frappe.db.sql(sql, params)

def safe_dynamic_filters(filters: dict):
    # safe: build parameterized filters with whitelisted keys
    allowed = {"category", "status", "brand"}
    parts = []
    params = []
    for k, v in filters.items():
        if k not in allowed:
            continue
        parts.append(f"{k} = %s")
        params.append(v)
    where_clause = " AND ".join(parts) if parts else "1=1"
    where_clause = " AND ".join(parts) if parts else "1=1"
    sql = f"SELECT * FROM `tabProduct` WHERE {where_clause}"
    return frappe.db.sql(sql, tuple(params))

# ---------------------------------------------------------------------
# 8) Executing raw SQL from user-supplied stored-proc names or functions
# ---------------------------------------------------------------------
def vuln_call_proc(proc_name: str, arg):
    """Vulnerable: calling a procedure/function whose name comes from user input"""
    sql = f"SELECT {proc_name}('{arg}')"   # unsafe: proc_name injected
    return frappe.db.sql(sql)

def safe_call_proc(proc_name: str, arg, allowed_procs: List[str]):
    # safe: only allow a controlled list of procedures
    if proc_name not in allowed_procs:
        raise ValueError("Procedure not allowed")
    sql = f"SELECT {proc_name}(%s)"
    return frappe.db.sql(sql, (arg,))

# ---------------------------------------------------------------------
# End of examples
# ---------------------------------------------------------------------

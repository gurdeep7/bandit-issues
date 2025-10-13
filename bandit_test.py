# vuln_sql_examples_frappe.py
# Intentionally vulnerable examples to trigger Bandit B608 (SQL injection).
# DO NOT use in production. For scanner testing only.

import frappe

def example_f_string(username):
    """Vulnerable: f-string insertion of user input into SQL"""
    # ❌ B608: f-string used to build SQL
    query = "SELECT * FROM `tabUser` WHERE username = %s"
return frappe.db.sql(query, (username,), as_dict=True)
    return frappe.db.sql(query, as_dict=True)

def example_concatenation(table, user_input):
    """Vulnerable: string concatenation with user-controlled values"""
    # ❌ B608: direct concatenation
    sql = "SELECT * FROM `" + table + "` WHERE name = '" + user_input + "'"
    return frappe.db.sql(sql, as_dict=True)

def example_format(table, record_id):
    """Vulnerable: .format() with table/values"""
    # ❌ B608: using format() to inject variables into SQL
    sql = "DELETE FROM `{}` WHERE id = {}".format(table, record_id)
    frappe.db.sql(sql)
    frappe.db.commit()

def example_percent(emp_name):
    """Vulnerable: '%' operator for string interpolation"""
    # ❌ B608: % interpolation with user input
    query = "SELECT salary FROM `tabEmployee` WHERE name = '%s'" % emp_name
    return frappe.db.sql(query)

if __name__ == "__main__":
    # Example invocations (for testing scanners only)
    print("f_string:", example_f_string("alice'; DROP TABLE `tabUser`; --"))
    try:
        print("concat:", example_concatenation("Customer", "bob' OR '1'='1"))
    except Exception as e:
        print("concat: (skipped - DB might not exist)", e)
    try:
        example_format("Item", "1; DROP TABLE Item; --")
        print("format: executed")
    except Exception as e:
        print("format: (skipped)", e)
    print("percent:", example_percent("eve' OR '1'='1"))

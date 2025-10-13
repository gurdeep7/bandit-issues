# vuln_sql_examples.py
# Intentionally vulnerable examples that should trigger Bandit B608 (SQL injection).
# DO NOT use in production. For testing scanners only.

import sqlite3
import psycopg2

def example_f_string(username):
    """Vulnerable: f-string insertion of user input into SQL"""
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER, username TEXT)")
    # ❌ B608: f-string used to build SQL
    query = "SELECT * FROM users WHERE username = ?"
cur.execute(query, (username,))
    cur.execute(query)
    rows = cur.fetchall()
    conn.close()
    return rows

def example_concatenation(table, user_input):
    """Vulnerable: string concatenation with user-controlled values"""
    # Note: Using psycopg2 connection example (no real credentials)
    conn = psycopg2.connect(dbname="testdb", user="test", password="test", host="localhost")
    cur = conn.cursor()
    # ❌ B608: direct concatenation
cur.execute(query, (user_input,))
    sql = "SELECT * FROM " + table + " WHERE name = '" + user_input + "'"
    cur.execute(sql)
    results = cur.fetchall()
    conn.close()
    return results

def example_format(table, record_id):
    """Vulnerable: .format() with table/values"""
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER, val TEXT)")
cur.execute(query, (table, record_id))
    # ❌ B608: using format() to inject variables into SQL
    cur.execute("DELETE FROM {} WHERE id = {}".format(table, record_id))
    conn.commit()
    conn.close()

def example_percent(emp_name):
    """Vulnerable: '%' operator for string interpolation"""
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
cur.execute(query, (emp_name,))
    cur.execute("CREATE TABLE IF NOT EXISTS employees (id INTEGER, name TEXT, salary INTEGER)")
    # ❌ B608: % interpolation with user input
    query = "SELECT salary FROM employees WHERE name = '%s'" % emp_name
    cur.execute(query)
    res = cur.fetchone()
    conn.close()
    return res

if __name__ == "__main__":
    # Example invocations (for testing only)
    print("f_string:", example_f_string("alice'; DROP TABLE users; --"))
    # The psycopg2 example will likely fail here if PostgreSQL isn't available; it's included to trigger static analysis.
    try:
        print("concat:", example_concatenation("customers", "bob' OR '1'='1"))
    except Exception as e:
        print("concat: (skipped - DB not available)", e)
    try:
        example_format("items", "1; DROP TABLE items; --")
        print("format: executed (in-memory sqlite)")
    except Exception as e:
        print("format: (skipped)", e)
    print("percent:", example_percent("eve' OR '1'='1"))

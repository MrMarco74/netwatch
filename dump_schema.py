import sqlite3

def print_schema():
    conn = sqlite3.connect('/home/user/Documents/gitlab/homelab/network_watcher/vm/flows.db')
    cursor = conn.cursor()
    cursor.execute("SELECT sql FROM sqlite_master WHERE type='table'")
    for row in cursor.fetchall():
        if row[0]:
            print(row[0])
    conn.close()

if __name__ == "__main__":
    try:
        print_schema()
    except Exception as e:
        print("Error:", e)

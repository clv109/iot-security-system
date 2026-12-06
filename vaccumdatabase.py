import sqlite3

# VACUUM command to clear deleted data and rewrite database
with sqlite3.connect("surveillance.db") as conn:
  conn.execute("VACUUM")


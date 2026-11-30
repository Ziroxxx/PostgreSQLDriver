from postgres import Postgres

db = Postgres(
    host="127.0.0.1",
    port=5435,
    user="",
    password="",
    database=""
)

try:
    columns, rows = db.execute(
        "SELECT * from src.sales;"
    )

    print(columns)
    print(rows)
finally:
    db.close()
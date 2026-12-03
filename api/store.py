import os

import psycopg
from psycopg.rows import dict_row


def connect():
    return psycopg.connect(
        os.environ["DATABASE_URL"], client_encoding="UTF8", connect_timeout=3,
        options="-c statement_timeout=5000", row_factory=dict_row,
    )

import sqlite3
import pandas as pd
from datetime import datetime

DB_NAME = "cyberpilot.db"


def init_db():

    conn = sqlite3.connect(DB_NAME)

    cursor = conn.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY,
            password TEXT,
            role TEXT
        )
        """
    )

    cursor.execute(
    """
    CREATE TABLE IF NOT EXISTS incidents(
        incident_id TEXT PRIMARY KEY,
        analyst TEXT,
        title TEXT,
        description TEXT,

        threat_type TEXT,
        severity TEXT,
        confidence INTEGER,

        mitre_mapping TEXT,
        root_cause TEXT,
        indicators_of_compromise TEXT,
        business_impact TEXT,
        immediate_actions TEXT,
        executive_summary TEXT,

        recommendations TEXT,
        created_at TEXT
    )
    """
)

    conn.commit()
    conn.close()


def create_default_admin():

    conn = sqlite3.connect(DB_NAME)

    cursor = conn.cursor()

    cursor.execute(
        """
        INSERT OR IGNORE INTO users
        VALUES(
            'admin',
            'admin123',
            'Admin'
        )
        """
    )

    conn.commit()
    conn.close()


def save_incident(
    incident_id,
    analyst,
    title,
    description,
    threat_type,
    severity,
    confidence,
    mitre_mapping,
    root_cause,
    indicators_of_compromise,
    business_impact,
    immediate_actions,
    executive_summary,
    recommendations
):

    conn = sqlite3.connect(DB_NAME)

    cursor = conn.cursor()

    cursor.execute(
        """
        INSERT INTO incidents(
            incident_id,
            analyst,
            title,
            description,

            threat_type,
            severity,
            confidence,

            mitre_mapping,
            root_cause,
            indicators_of_compromise,
            business_impact,
            immediate_actions,
            executive_summary,

            recommendations,
            created_at
        )
        VALUES(
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )
        """,
        (
            incident_id,
            analyst,
            title,
            description,

            threat_type,
            severity,
            confidence,

            mitre_mapping,
            root_cause,
            indicators_of_compromise,
            business_impact,
            immediate_actions,
            executive_summary,

            recommendations,

            datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        )
    )

    conn.commit()
    conn.close()


def load_incidents():

    conn = sqlite3.connect(DB_NAME)

    df = pd.read_sql_query(
        """
        SELECT *
        FROM incidents
        ORDER BY created_at DESC
        """,
        conn
    )

    conn.close()

    return df
def delete_incident(
    incident_id
):

    conn = sqlite3.connect(DB_NAME)

    cursor = conn.cursor()

    cursor.execute(
        """
        DELETE FROM incidents
        WHERE incident_id = ?
        """,
        (
            incident_id,
        )
    )

    conn.commit()
    conn.close()

def get_incident_stats():

    conn = sqlite3.connect(DB_NAME)

    cursor = conn.cursor()

    cursor.execute(
        "SELECT COUNT(*) FROM incidents"
    )

    total = cursor.fetchone()[0]

    conn.close()

    return total
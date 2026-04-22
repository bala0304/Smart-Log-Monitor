import os
import logging
import psycopg2
from psycopg2 import pool
from psycopg2.extras import Json
from contextlib import contextmanager

logger = logging.getLogger(__name__)

# Constants for defensive programming
MAX_LOG_SIZE = 5000
MAX_TEXT_SIZE = 1000

class IntelligenceStore:
    def __init__(self):
        # Synchronized with your .env and PostgreSQL setup
        self.conn_params = {
            "dbname": os.getenv("DB_NAME", "ai_sec_monitor"),
            "user": os.getenv("DB_USER", "sec_admin"),
            "password": os.getenv("DB_PASSWORD"),
            "host": os.getenv("DB_HOST", "127.0.0.1"),
            "port": os.getenv("DB_PORT", "5432"),
            "connect_timeout": 5
        }

        self._validate_env()

        try:
            # SimpleConnectionPool is perfect for your single-monitor script
            self.connection_pool = psycopg2.pool.SimpleConnectionPool(
                1, 10, **self.conn_params
            )
            logger.info("✅ PostgreSQL connection pool initialized.")
        except Exception:
            logger.exception("❌ Failed to initialize PostgreSQL connection pool.")
            self.connection_pool = None

    def _validate_env(self):
        """Ensures we don't start without credentials."""
        if not self.conn_params["password"]:
            raise ValueError("CRITICAL: DB_PASSWORD is missing in .env file")

    def _sanitize_text(self, text: str, max_len: int) -> str:
        """Prevents log injection and buffer overflows."""
        if not text:
            return "N/A"
        text = str(text)
        # Redact common prompt injection phrases to keep DB clean
        dangerous_patterns = ["ignore previous instructions", "system:", "assistant:"]
        lowered = text.lower()
        for pattern in dangerous_patterns:
            lowered = lowered.replace(pattern, "[REDACTED]")
        return text[:max_len]

    def _sanitize_findings(self, findings):
        """Ensures findings is always a list of clean strings."""
        if not isinstance(findings, list):
            return []
        return [self._sanitize_text(item, 300) for item in findings][:20]

    @contextmanager
    def get_connection(self):
        """Context manager to handle pool check-out/check-in."""
        if not self.connection_pool:
            raise RuntimeError("Database connection pool is not active.")
        conn = self.connection_pool.getconn()
        try:
            yield conn
        except Exception:
            conn.rollback()
            raise
        finally:
            self.connection_pool.putconn(conn)

    def save_analysis(self, analysis_obj, raw_logs, provider):
        """
        Saves the SecurityAnalysis object to PostgreSQL.
        Synchronized with table: threat_intelligence
        """
        # Note: Using 'event_timestamp' to match your SQL 'CREATE TABLE'
        insert_query = """
        INSERT INTO threat_intelligence 
        (status, risk_level, source_logs, findings, remediation, llm_provider, event_timestamp)
        VALUES (%s, %s, %s, %s, %s, %s, NOW());
        """

        try:
            # Extract data using getattr for resilience against AI naming variations
            status = self._sanitize_text(getattr(analysis_obj, 'status', 'UNKNOWN'), 50).upper()
            risk_level = self._sanitize_text(getattr(analysis_obj, 'risk_level', 'LOW'), 20).upper()
            safe_logs = self._sanitize_text(raw_logs, MAX_LOG_SIZE)
            findings = self._sanitize_findings(getattr(analysis_obj, 'findings', []))
            remediation = self._sanitize_text(getattr(analysis_obj, 'remediation', 'N/A'), MAX_TEXT_SIZE)
            provider_name = self._sanitize_text(provider, 50)

            # Strict validation for ENUM-like fields
            if status not in ["CLEAN", "THREAT DETECTED", "ERROR"]:
                status = "UNKNOWN"
            if risk_level not in ["LOW", "MEDIUM", "HIGH"]:
                risk_level = "LOW"

            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(insert_query, (
                        status,
                        risk_level,
                        safe_logs,
                        Json(findings),
                        remediation,
                        provider_name
                    ))
                conn.commit()
            logger.info(f"📊 Intelligence Saved: {status} | Risk: {risk_level} via {provider_name}")

        except psycopg2.Error:
            logger.exception("PostgreSQL Database Error")
        except Exception:
            logger.exception("Unexpected error during intelligence storage")

    def close_all(self):
        """Properly shuts down the pool on script exit."""
        if self.connection_pool:
            self.connection_pool.closeall()
            logger.info("PostgreSQL pool closed safely.")

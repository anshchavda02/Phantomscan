"""Curated vendor-exact database error signature patterns.

Every pattern here is specific enough that it could only reasonably appear in
an actual database error message — never generic words like "sql" or "database"
alone.  Used by :class:`SQLiDetector` to confirm error-based SQL injection.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class ErrorMatch:
    """A confirmed database error signature match."""

    db_type: str
    signature: str          # the regex pattern that matched
    matched_text: str       # the actual text fragment found


# ── Vendor-exact error signatures ─────────────────────────────────────────────
# Each pattern MUST be highly specific to its database engine.  Generic
# substrings like "sql", "error", "database", "syntax error" are FORBIDDEN
# because they appear in WAF block pages, blog posts, and framework debug
# pages that are unrelated to real injection.

SIGNATURES: list[dict[str, object]] = [
    {
        "db_type": "MySQL",
        "patterns": [
            r"SQL syntax.{0,80}?MySQL",
            r"Warning:.{0,40}?\Wmysqli?_",
            r"mysql_fetch_array\(\)",
            r"mysql_fetch_assoc\(\)",
            r"mysql_num_rows\(\)",
            r"mysql_result\(\)",
            r"mysqli_fetch_array\(\)",
            r"mysqli_query\(\)",
            r"mysql_query\(\)",
            r"supplied argument is not a valid MySQL result",
            r"You have an error in your SQL syntax",
            r"MySQLSyntaxErrorException",
            r"valid MySQL result",
            r"check the manual that corresponds to your (MySQL|MariaDB) server version",
        ],
    },
    {
        "db_type": "PostgreSQL",
        "patterns": [
            r"PostgreSQL.{0,80}?ERROR",
            r"Warning:.{0,40}?\Wpg_",
            r"valid PostgreSQL result",
            r"Npgsql\.",
            r"PG::SyntaxError",
            r"org\.postgresql\.util\.PSQLException",
        ],
    },
    {
        "db_type": "MSSQL",
        "patterns": [
            r"Driver.{0,60}?SQL[\-\_\ ]*Server",
            r"OLE DB.{0,60}?SQL Server",
            r"\bSQL Server[^&<\n]{1,60}Driver",
            r"Warning:.{0,40}?\Wmssql_",
            r"System\.Data\.SqlClient\.SqlException",
            r"System\.Data\.OleDb\.OleDbException",
            r"System\.Data\.Odbc\.OdbcException",
            r"Unclosed quotation mark after the character string",
            r"Microsoft OLE DB Provider for ODBC Drivers",
            r"Microsoft OLE DB Provider for SQL Server",
            r"ODBC SQL Server Driver",
            r"Incorrect syntax near ['\"\w]",
            r"Line \d+: Incorrect syntax near",
            r"Procedure or function '.*?' expects parameter",
        ],
    },
    {
        "db_type": "Access",
        "patterns": [
            r"Microsoft JET Database Engine",
            r"Microsoft Access Database Engine",
            r"ODBC Microsoft Access Driver",
            r"Syntax error in string in query expression",
            r"Syntax error \(missing operator\) in query expression",
            r"Syntax error in query expression",
            r"Cannot open database requested by the login",
        ],
    },
    {
        "db_type": "Oracle",
        "patterns": [
            r"\bORA-[0-9]{4,5}\b",
            r"Oracle error",
            r"Oracle.{0,60}?Driver",
            r"Warning:.{0,40}?\Woci_",
            r"quoted string not properly terminated",
        ],
    },
    {
        "db_type": "SQLite",
        "patterns": [
            r"SQLite/JDBCDriver",
            r"SQLite\.Exception",
            r"System\.Data\.SQLite\.SQLiteException",
            r"Warning:.{0,40}?\Wsqlite_",
            r"\[SQLITE_ERROR\]",
            r"sqlite3\.OperationalError",
            r"SequelizeDatabaseError",
            r"SQLITE_ERROR: unrecognized token",
            r"SQLITE_ERROR: near \".*?\": syntax error",
        ],
    },
    {
        "db_type": "Generic",
        "patterns": [
            r"SQLSTATE\[\w+\]",
            r"Database query failed",
            r"An error occurred while executing the database query",
        ],
    },
    {
        "db_type": "MongoDB",
        "patterns": [
            r"MongoError",
            r"MongoServerError",
            r"CastError: Cast to ObjectId failed",
        ],
    },
]

# Pre-compile for performance
_COMPILED: list[tuple[str, re.Pattern[str]]] = []
for _db in SIGNATURES:
    _db_type = str(_db["db_type"])
    for _raw in _db["patterns"]:  # type: ignore[union-attr]
        _COMPILED.append((_db_type, re.compile(str(_raw), re.IGNORECASE)))


def find_all_signatures(body: str) -> list[ErrorMatch]:
    """Scan *body* for all matching vendor-exact database error signatures."""
    matches: list[ErrorMatch] = []
    seen: set[str] = set()
    for db_type, pattern in _COMPILED:
        match = pattern.search(body)
        if match and pattern.pattern not in seen:
            seen.add(pattern.pattern)
            matches.append(
                ErrorMatch(
                    db_type=db_type,
                    signature=pattern.pattern,
                    matched_text=match.group(0),
                )
            )
    return matches


def find_signature(body: str) -> Optional[ErrorMatch]:
    """Scan *body* for a vendor-exact database error signature.

    Returns the first :class:`ErrorMatch` found, or ``None`` if no
    vendor-specific error pattern is present.
    """
    for db_type, pattern in _COMPILED:
        match = pattern.search(body)
        if match:
            return ErrorMatch(
                db_type=db_type,
                signature=pattern.pattern,
                matched_text=match.group(0),
            )
    return None


def check_db_error(body: str) -> Optional[tuple[str, str]]:
    """Check body for DB error and return (db_type, pattern) or None."""
    match = find_signature(body)
    if match:
        return (match.db_type, match.signature)
    return None


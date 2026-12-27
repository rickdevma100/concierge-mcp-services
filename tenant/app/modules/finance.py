"""Finance Concierge MCP tools: Expense tracking, categorization, budgets, and monthly reports."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sqlalchemy.engine import Engine

DEFAULT_CURRENCY = os.getenv("DEFAULT_CURRENCY", "INR")

TOOLS_SCHEMA = [
    {
        "name": "expense_log",
        "description": "Log an expense in the tenant's PostgreSQL finance ledger and check budget alerts.",
        "inputSchema": {
            "type": "object",
            "required": ["amount", "merchant", "category"],
            "properties": {
                "amount": {"type": "number", "description": "Major currency units, e.g. 450.50"},
                "currency": {"type": "string", "default": DEFAULT_CURRENCY},
                "merchant": {"type": "string"},
                "category": {"type": "string"},
                "notes": {"type": "string", "default": ""},
                "source": {"type": "string", "default": "manual"},
            },
        },
    },
    {
        "name": "budget_set",
        "description": "Create or update a monthly category budget limit.",
        "inputSchema": {
            "type": "object",
            "required": ["category", "limit_amount"],
            "properties": {
                "category": {"type": "string"},
                "limit_amount": {"type": "number"},
                "currency": {"type": "string", "default": DEFAULT_CURRENCY},
                "alert_threshold_pct": {"type": "integer", "default": 80},
            },
        },
    },
    {
        "name": "finance_monthly_report",
        "description": "Generate a category breakdown & budget utilization report for a given YYYY-MM month.",
        "inputSchema": {
            "type": "object",
            "required": ["year_month"],
            "properties": {"year_month": {"type": "string", "description": "Format YYYY-MM"}},
        },
    },
]


def evaluate_budget_status(spent_minor: int, limit_minor: int, alert_threshold_pct: int = 80) -> dict[str, Any]:
    pct = round((spent_minor / limit_minor) * 100.0, 2) if limit_minor > 0 else 0.0
    status = "OK"
    if spent_minor > limit_minor:
        status = "EXCEEDED"
    elif pct >= alert_threshold_pct:
        status = "WARNING"
    return {
        "spent_major": round(spent_minor / 100.0, 2),
        "limit_major": round(limit_minor / 100.0, 2),
        "utilization_pct": pct,
        "status": status,
    }


async def handle_finance_tool(name: str, args: dict[str, Any], engine: Engine) -> dict[str, Any]:
    from sqlalchemy import text

    if name == "expense_log":
        amount_minor = int(round(float(args["amount"]) * 100))
        currency = args.get("currency", DEFAULT_CURRENCY)
        category = args["category"].strip().lower()
        with engine.begin() as conn:
            row = conn.execute(
                text("""
                    INSERT INTO expenses (amount_minor, currency, merchant, category, notes, source)
                    VALUES (:amount_minor, :currency, :merchant, :category, :notes, :source)
                    RETURNING id::text, occurred_at
                """),
                {
                    "amount_minor": amount_minor,
                    "currency": currency,
                    "merchant": args["merchant"],
                    "category": category,
                    "notes": args.get("notes", ""),
                    "source": args.get("source", "manual"),
                },
            ).mappings().one()

            budget = conn.execute(
                text("SELECT limit_minor, alert_threshold_pct FROM budgets WHERE category = :cat"),
                {"cat": category},
            ).mappings().first()

            alert = None
            if budget:
                spent = conn.execute(
                    text("""
                        SELECT COALESCE(SUM(amount_minor), 0) AS total
                        FROM expenses
                        WHERE category = :cat
                          AND date_trunc('month', occurred_at) = date_trunc('month', NOW())
                    """),
                    {"cat": category},
                ).scalar_one()
                alert = evaluate_budget_status(int(spent), int(budget["limit_minor"]), int(budget["alert_threshold_pct"]))

        return {
            "id": row["id"],
            "amount": round(amount_minor / 100.0, 2),
            "currency": currency,
            "category": category,
            "occurred_at": row["occurred_at"].isoformat(),
            "budget_status": alert,
        }

    if name == "budget_set":
        limit_minor = int(round(float(args["limit_amount"]) * 100))
        category = args["category"].strip().lower()
        with engine.begin() as conn:
            conn.execute(
                text("""
                    INSERT INTO budgets (category, limit_minor, currency, alert_threshold_pct)
                    VALUES (:category, :limit_minor, :currency, :alert_pct)
                    ON CONFLICT (category) DO UPDATE
                    SET limit_minor = EXCLUDED.limit_minor,
                        currency = EXCLUDED.currency,
                        alert_threshold_pct = EXCLUDED.alert_threshold_pct,
                        updated_at = NOW()
                """),
                {
                    "category": category,
                    "limit_minor": limit_minor,
                    "currency": args.get("currency", DEFAULT_CURRENCY),
                    "alert_pct": int(args.get("alert_threshold_pct", 80)),
                },
            )
        return {"category": category, "limit_amount": round(limit_minor / 100.0, 2), "status": "SAVED"}

    if name == "finance_monthly_report":
        ym = args["year_month"]
        with engine.connect() as conn:
            rows = conn.execute(
                text("""
                    SELECT e.category,
                           SUM(e.amount_minor) AS spent_minor,
                           COUNT(*) AS tx_count,
                           b.limit_minor,
                           COALESCE(b.alert_threshold_pct, 80) AS alert_pct
                    FROM expenses e
                    LEFT JOIN budgets b ON b.category = e.category
                    WHERE to_char(e.occurred_at, 'YYYY-MM') = :ym
                    GROUP BY e.category, b.limit_minor, b.alert_threshold_pct
                    ORDER BY spent_minor DESC
                """),
                {"ym": ym},
            ).mappings().all()

        categories = []
        grand_total = 0
        for r in rows:
            spent = int(r["spent_minor"])
            grand_total += spent
            entry: dict[str, Any] = {
                "category": r["category"],
                "spent": round(spent / 100.0, 2),
                "transactions": int(r["tx_count"]),
            }
            if r["limit_minor"] is not None:
                entry["budget"] = evaluate_budget_status(spent, int(r["limit_minor"]), int(r["alert_pct"]))
            categories.append(entry)

        return {"year_month": ym, "total_spent": round(grand_total / 100.0, 2), "categories": categories}

    raise KeyError(f"Unknown finance tool: {name}")

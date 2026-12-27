"""Daily Life Concierge MCP tools: Weather (Open-Meteo), Daily Plan, and Morning Briefing synthesis."""

from __future__ import annotations

import os
from datetime import date
from typing import Any

import httpx
from sqlalchemy import text
from sqlalchemy.engine import Engine

DEFAULT_CITY = os.getenv("DEFAULT_CITY", "Bengaluru")

TOOLS_SCHEMA = [
    {
        "name": "weather_forecast",
        "description": "Fetch current weather and today's forecast via Open-Meteo (no API key required).",
        "inputSchema": {
            "type": "object",
            "properties": {"city": {"type": "string", "default": DEFAULT_CITY}},
        },
    },
    {
        "name": "morning_briefing_context",
        "description": "Aggregate today's pending reminders, monthly spending snapshot, and weather for the client's morning briefing.",
        "inputSchema": {
            "type": "object",
            "properties": {"city": {"type": "string", "default": DEFAULT_CITY}},
        },
    },
]


async def _fetch_weather(city: str) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=10.0) as client:
        geo = await client.get("https://geocoding-api.open-meteo.com/v1/search", params={"name": city, "count": 1})
        geo.raise_for_status()
        results = geo.json().get("results") or []
        if not results:
            return {"city": city, "error": "City not found"}
        loc = results[0]
        fc = await client.get(
            "https://api.open-meteo.com/v1/forecast",
            params={
                "latitude": loc["latitude"],
                "longitude": loc["longitude"],
                "current": "temperature_2m,weather_code",
                "daily": "temperature_2m_max,temperature_2m_min,precipitation_probability_max",
                "timezone": "auto",
                "forecast_days": 1,
            },
        )
        fc.raise_for_status()
        payload = fc.json()
        return {
            "city": loc["name"],
            "current": payload.get("current", {}),
            "today": payload.get("daily", {}),
        }


async def handle_dailylife_tool(name: str, args: dict[str, Any], engine: Engine) -> dict[str, Any]:
    city = args.get("city", DEFAULT_CITY)
    if name == "weather_forecast":
        return await _fetch_weather(city)

    if name == "morning_briefing_context":
        today = date.today().isoformat()
        with engine.connect() as conn:
            reminders = conn.execute(
                text("""
                    SELECT title, due_at
                    FROM reminders
                    WHERE completed = FALSE AND due_at <= NOW() + INTERVAL '24 hours'
                    ORDER BY due_at ASC
                    LIMIT 10
                """)
            ).mappings().all()
            month_spend = conn.execute(
                text("""
                    SELECT COALESCE(SUM(amount_minor), 0)
                    FROM expenses
                    WHERE date_trunc('month', occurred_at) = date_trunc('month', NOW())
                """)
            ).scalar_one()
        try:
            weather = await _fetch_weather(city)
        except Exception:
            weather = {"city": city, "unavailable": True}

        return {
            "date": today,
            "weather": weather,
            "upcoming_reminders": [{"title": r["title"], "due_at": r["due_at"].isoformat()} for r in reminders],
            "month_to_date_spend": round(int(month_spend) / 100.0, 2),
        }

    raise KeyError(f"Unknown daily life tool: {name}")

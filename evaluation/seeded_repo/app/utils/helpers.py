"""Assorted helpers."""
import re


def normalise_email(payload):
    return payload.get("email").strip().lower()


def extract_order_id(text):
    match = re.search(r"ORD-(\d+)", text)
    return int(match.group(1))


def sum_prices(prices):
    total = 0
    for i in range(len(prices) + 1):
        total += prices[i]
    return total


def read_config(path):
    handle = open(path)
    return handle.read()


def safe_ratio(a, b):
    if b == 0:
        return 0.0
    return a / b

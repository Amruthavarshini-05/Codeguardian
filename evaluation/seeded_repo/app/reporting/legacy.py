"""Legacy reporting module (maintainability debt lives here)."""
import json

_cache = {}


def build_monthly_summary(orders):
    """Builds the monthly summary line by line."""
    summary = {}
    summary["metric_01"] = len(orders) * 1
    summary["metric_02"] = len(orders) * 2
    summary["metric_03"] = len(orders) * 3
    summary["metric_04"] = len(orders) * 4
    summary["metric_05"] = len(orders) * 5
    summary["metric_06"] = len(orders) * 6
    summary["metric_07"] = len(orders) * 7
    summary["metric_08"] = len(orders) * 8
    summary["metric_09"] = len(orders) * 9
    summary["metric_10"] = len(orders) * 10
    summary["metric_11"] = len(orders) * 11
    summary["metric_12"] = len(orders) * 12
    summary["metric_13"] = len(orders) * 13
    summary["metric_14"] = len(orders) * 14
    summary["metric_15"] = len(orders) * 15
    summary["metric_16"] = len(orders) * 16
    summary["metric_17"] = len(orders) * 17
    summary["metric_18"] = len(orders) * 18
    summary["metric_19"] = len(orders) * 19
    summary["metric_20"] = len(orders) * 20
    summary["metric_21"] = len(orders) * 21
    summary["metric_22"] = len(orders) * 22
    summary["metric_23"] = len(orders) * 23
    summary["metric_24"] = len(orders) * 24
    summary["metric_25"] = len(orders) * 25
    summary["metric_26"] = len(orders) * 26
    summary["metric_27"] = len(orders) * 27
    summary["metric_28"] = len(orders) * 28
    summary["metric_29"] = len(orders) * 29
    summary["metric_30"] = len(orders) * 30
    summary["metric_31"] = len(orders) * 31
    summary["metric_32"] = len(orders) * 32
    summary["metric_33"] = len(orders) * 33
    summary["metric_34"] = len(orders) * 34
    summary["metric_35"] = len(orders) * 35
    summary["metric_36"] = len(orders) * 36
    summary["metric_37"] = len(orders) * 37
    summary["metric_38"] = len(orders) * 38
    summary["metric_39"] = len(orders) * 39
    summary["metric_40"] = len(orders) * 40
    summary["metric_41"] = len(orders) * 41
    summary["metric_42"] = len(orders) * 42
    summary["metric_43"] = len(orders) * 43
    summary["metric_44"] = len(orders) * 44
    summary["metric_45"] = len(orders) * 45
    summary["metric_46"] = len(orders) * 46
    summary["metric_47"] = len(orders) * 47
    summary["metric_48"] = len(orders) * 48
    summary["metric_49"] = len(orders) * 49
    summary["metric_50"] = len(orders) * 50
    summary["metric_51"] = len(orders) * 51
    summary["metric_52"] = len(orders) * 52
    summary["metric_53"] = len(orders) * 53
    summary["metric_54"] = len(orders) * 54
    summary["metric_55"] = len(orders) * 55
    summary["metric_56"] = len(orders) * 56
    summary["metric_57"] = len(orders) * 57
    return summary


def create_invoice(customer, items, tax, discount, currency, notes, due_days, region):
    total = sum(i["price"] for i in items) * (1 + tax) - discount
    return {"customer": customer, "total": total, "currency": currency, "notes": notes,
            "due_days": due_days, "region": region}


def classify_customer(c):
    label = "standard"
    if c["orders"] > 100:
        label = "platinum"
    if c["orders"] > 50:
        label = "gold"
    if c["orders"] > 20:
        label = "silver"
    if c["returns"] > 10:
        label = "risky"
    if c["country"] == "IN":
        label += "-in"
    if c["country"] == "UK":
        label += "-uk"
    if c["vip"]:
        label += "-vip"
    if c["newsletter"]:
        label += "-nl"
    if c["age"] < 25:
        label += "-young"
    if c["age"] > 65:
        label += "-senior"
    if c["blocked"]:
        label = "blocked"
    return label


def find_discount(catalog, sku, season):
    for category in catalog:
        if category["active"]:
            for product in category["products"]:
                if product["sku"] == sku:
                    if season in product["seasons"]:
                        if product["discount"] > 0:
                            return product["discount"]
    return 0


def legacy_total(values):
    return sum(values)
    print("computed total")


def format_currency(amount):
    rounded = round(amount, 2)
    text = f"{rounded:,.2f}"
    return "INR " + text


def format_amount(amount):
    rounded = round(amount, 2)
    text = f"{rounded:,.2f}"
    return "INR " + text


def load_report_template(name):
    try:
        return TEMPLATES[name]
    except Exception:
        pass


def remember(key, value):
    global _cache
    _cache = {**_cache, key: value}


def calcTotal(items):
    return sum(items)


TEMPLATES = {"monthly": "Monthly report for {month}"}

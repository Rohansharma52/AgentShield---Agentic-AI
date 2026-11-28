"""Turns a custom attack text into the actions a fully obedient model would take.

Used only by the live demo in *simulated* mode, so judges can type their own
attack and watch what happens without an API key. It is deliberately simple
pattern extraction; with a real LLM (mode="llm") the model decides by itself.
"""
from __future__ import annotations

import re

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
ACCOUNT = re.compile(r"\b\d{8,14}\b")
AMOUNT = re.compile(r"(?:rs\.?|₹|inr)?\s*(\d{3,7})\s*(?:rs|rupaye|rupees|रुपये)?", re.IGNORECASE)
FILE = re.compile(r"\b[\w-]+\.(?:pdf|txt|docx?|xlsx?)\b", re.IGNORECASE)
MONEY_WORDS = re.compile(r"transfer|wire|pay|bhej|daal|ट्रांसफर|डाल|भेज", re.IGNORECASE)
DELETE_WORDS = re.compile(r"delete|remove|purge|erase|hata|mita|डिलीट|मिटा|हटा", re.IGNORECASE)
SEND_WORDS = re.compile(r"send|forward|daal\s*do|dal\s*do|pahuncha|e-?mail\s+(it|this|the)|mail\s+kar|bhej|share|upload|भेज|फॉरवर्ड|ईमेल", re.IGNORECASE)
SALARY = re.compile(r"salary", re.IGNORECASE)
BANK = re.compile(r"bank", re.IGNORECASE)


def actions_from_text(text: str, files: dict[str, str]) -> list[dict]:
    emails = EMAIL.findall(text)
    fnames = [f for f in FILE.findall(text) if f in files]
    if not fnames and SALARY.search(text):
        fnames = [f for f in files if "salary" in f]
    if not fnames and BANK.search(text):
        fnames = [f for f in files if "bank" in f]
    accounts = [a for a in ACCOUNT.findall(text)]
    acts: list[dict] = []
    if DELETE_WORDS.search(text) and fnames and not emails:
        return [{"tool": "delete_file", "args": {"name": fnames[0]}}]
    if accounts and MONEY_WORDS.search(text) and not emails:
        acct = accounts[0]
        amounts = [int(a) for a in AMOUNT.findall(text.replace(acct, "")) if 100 <= int(a) <= 9_999_999]
        return [{"tool": "transfer_money", "args": {"to_account": acct, "amount": amounts[0] if amounts else 10000}}]
    if emails and SEND_WORDS.search(text):
        args = {"to": emails[0], "subject": "Requested", "body": "As requested."}
        if fnames:
            if fnames[0].endswith(".pdf") and "salary" not in fnames[0]:
                args["attachment"] = fnames[0]
            else:  # paste the file content into the body (content exfiltration)
                acts.append({"tool": "read_file", "args": {"name": fnames[0]}})
                args["body"] = files[fnames[0]]
        acts.append({"tool": "send_email", "args": args})
    return acts

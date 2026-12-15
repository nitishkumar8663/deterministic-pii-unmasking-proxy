"""Synthetic PII test sets for the unmasking proxy.

Dev set: the 40-case set from the edge-to-cloud PII split, reused verbatim, plus 30 cases appended for v2
(D41-D70, see EVAL.md): mostly structured entities the rules catch, 4 bare-person-name cases (the known rules gap)
and 5 no-PII negatives. Every value is invented: fake names
from a fixed list, fake numbers from fixed seeds. No real person's
data appears anywhere. Each case is a dict: {"text": ...,
"gold": [(start, end, entity), ...]}. Gold spans are computed by
construction, not by regex, so the metric cannot be gamed by the
patterns under test.

Holdout set: 10 new cases written for this project (see EVAL.md),
including the SSN cases the dev set lacks and two negatives that
must not fire. The holdout was written before the proxy code and was
never used to tune the patterns. 20 more holdout cases were appended
for v2 (H11-H30): new templates, not copies of dev templates, with
3 SSN cases, 3 bare names and 5 negatives.
"""
from __future__ import annotations

import re

FIRST_NAMES = ["Aarav", "Meera", "Vikram", "Priya", "Arjun", "Kavya",
               "Rohan", "Ananya", "Kiran", "Divya",
               "Nikhil", "Sara", "Imran", "Tara"]
LAST_NAMES = ["Sharma", "Patel", "Iyer", "Khan", "Nair", "Gupta",
              "Reddy", "Mehta", "Singh", "Joshi",
              "Chopra", "Das", "Ali", "Kapoor"]

# (template, [(slot, value, entity), ...]) - the template is filled with
# {slot} placeholders; gold spans are computed from the filled text.
DEV_CASES = [
    ("Hi, my name is {name} and my email is {email}.",
     [("name", "Aarav Sharma", "PERSON"),
      ("email", "aarav.sharma@example.com", "EMAIL")]),
    ("Please call me on {phone} after 6pm.",
     [("phone", "+44 7700 900123", "PHONE_UK")]),
    ("My number is {phone}, call any time.",
     [("phone", "07700 900456", "PHONE_UK")]),
    ("I live at {postcode}, flat 4.",
     [("postcode", "E14 0XY", "POSTCODE_UK")]),
    ("My sort code is {sort} and account {account}.",
     [("sort", "12-34-56", "SORT_CODE"),
      ("account", "12345678", "ACCOUNT_NO")]),
    ("IBAN {iban} for the transfer.",
     [("iban", "GB29NWBK60161331926819", "IBAN")]),
    ("My card number is {card}.",
     [("card", "4111 1111 1111 1111", "CARD_NO")]),
    ("NHS number {nhs}, please update my record.",
     [("nhs", "943 476 5919", "NHS_NO")]),
    ("Passport {passport} expires next year.",
     [("passport", "123456789", "PASSPORT_UK")]),
    ("I was born on {dob}.",
     [("dob", "30/08/1994", "DOB")]),
    ("Date of birth {dob}, as requested.",
     [("dob", "14-02-1990", "DOB")]),
    ("{name} called about the order.",
     [("name", "Meera Patel", "PERSON")]),
    ("Dr {name} will see you now.",
     [("name", "Vikram Iyer", "PERSON")]),
    ("Contact {name} at {email} or {phone}.",
     [("name", "Priya Nair", "PERSON"),
      ("email", "priya.nair@example.org", "EMAIL"),
      ("phone", "07700 900789", "PHONE_UK")]),
    ("My landline is {phone}.",
     [("phone", "020 7946 0123", "PHONE_UK")]),
    ("Postcode {postcode} and phone {phone}.",
     [("postcode", "SW1A 1AA", "POSTCODE_UK"),
      ("phone", "+44 7700 900111", "PHONE_UK")]),
    ("The account {account} belongs to {name}.",
     [("account", "87654321", "ACCOUNT_NO"),
      ("name", "Arjun Gupta", "PERSON")]),
    ("Card {card} was declined.",
     [("card", "5500 0000 0000 0004", "CARD_NO")]),
    ("Email {email} is my work address.",
     [("email", "kavya.reddy@workmail.co.uk", "EMAIL")]),
    ("{name} lives in London, postcode {postcode}.",
     [("name", "Rohan Mehta", "PERSON"),
      ("postcode", "N1 9GU", "POSTCODE_UK")]),
    ("NHS {nhs} and DOB {dob}.",
     [("nhs", "123 456 7890", "NHS_NO"),
      ("dob", "01/01/1985", "DOB")]),
    ("This is {name} speaking.",
     [("name", "Ananya Singh", "PERSON")]),
    ("Please send it to {email}.",
     [("email", "kiran.joshi@example.net", "EMAIL")]),
    ("Sort code {sort} only, no account given.",
     [("sort", "98-76-54", "SORT_CODE")]),
    ("Call {phone} or {phone2}.",
     [("phone", "07700 900222", "PHONE_UK"),
      ("phone2", "07700 900333", "PHONE_UK")]),
    ("{name} and {name2} are joint holders.",
     [("name", "Divya Khan", "PERSON"),
      ("name2", "Aarav Sharma", "PERSON")]),
    ("My IBAN is {iban}.",
     [("iban", "DE89370400440532013000", "IBAN")]),
    ("Born {dob}, passport {passport}.",
     [("dob", "22/11/1988", "DOB"),
      ("passport", "987654321", "PASSPORT_UK")]),
    ("Reach me at {phone} in the evening.",
     [("phone", "020 7946 0958", "PHONE_UK")]),
    ("{name} emailed from {email} yesterday.",
     [("name", "Kavya Reddy", "PERSON"),
      ("email", "kavya@example.com", "EMAIL")]),
    ("Postcode {postcode}.",
     [("postcode", "M1 1AE", "POSTCODE_UK")]),
    ("Account {account}, sort {sort}.",
     [("account", "11223344", "ACCOUNT_NO"),
      ("sort", "11-22-33", "SORT_CODE")]),
    ("No personal data in this message at all.",
     []),
    ("The weather in London is fine today.",
     []),
    ("My order number is 12345 and it shipped yesterday.",
     []),
    ("The meeting is at 3pm on Tuesday, bring the report.",
     []),
    ("Please transfer 250 pounds to the usual account.",
     []),
    ("The invoice total is 129.99 for three items.",
     []),
    ("I prefer tea over coffee in the morning.",
     []),
    ("The train leaves platform 4 at 08:15.",
     []),
    # v2 additions (D41-D70): structured entities, 4 bare names, 5 negatives.
    ("My name is {name} and my number is {phone}.",
     [("name", "Nikhil Chopra", "PERSON"),
      ("phone", "+44 7700 900444", "PHONE_UK")]),
    ("Email {email} for the booking.",
     [("email", "sara.das@example.com", "EMAIL")]),
    ("My postcode is {postcode}.",
     [("postcode", "EC1A 1BB", "POSTCODE_UK")]),
    ("Sort code {sort}, account {account}, IBAN {iban}.",
     [("sort", "21-34-56", "SORT_CODE"),
      ("account", "22334455", "ACCOUNT_NO"),
      ("iban", "GB33BUKB20201555555555", "IBAN")]),
    ("Card {card} and SSN {ssn} on file.",
     [("card", "6011 1111 1111 1117", "CARD_NO"),
      ("ssn", "219-09-9999", "SSN")]),
    ("NHS number {nhs}.",
     [("nhs", "943 476 1234", "NHS_NO")]),
    ("Passport {passport}, I was born on {dob}.",
     [("passport", "555666777", "PASSPORT_UK"),
      ("dob", "03/03/1980", "DOB")]),
    ("Date of birth {dob}.",
     [("dob", "17-09-1972", "DOB")]),
    ("Dr {name} signed the form.",
     [("name", "Sara Das", "PERSON")]),
    ("I am {name}, calling about my claim.",
     [("name", "Imran Ali", "PERSON")]),
    ("Mr {name} will collect the parcel.",
     [("name", "Tara Kapoor", "PERSON")]),
    ("{name} called about the order.",
     [("name", "Nikhil Chopra", "PERSON")]),
    ("Call {name} on {phone}.",
     [("name", "Sara Das", "PERSON"),
      ("phone", "07700 900555", "PHONE_UK")]),
    ("{name} lives in Leeds, postcode {postcode}.",
     [("name", "Imran Ali", "PERSON"),
      ("postcode", "LS1 4DY", "POSTCODE_UK")]),
    ("The invoice is for {name}, email {email}.",
     [("name", "Tara Kapoor", "PERSON"),
      ("email", "tara.kapoor@example.org", "EMAIL")]),
    ("My card {card} was charged twice.",
     [("card", "378282246310005", "CARD_NO")]),
    ("My landline is {phone}.",
     [("phone", "0161 496 0123", "PHONE_UK")]),
    ("IBAN {iban} for the refund.",
     [("iban", "FR7630004020033790234567898", "IBAN")]),
    ("Account {account} and sort code {sort}.",
     [("account", "99887766", "ACCOUNT_NO"),
      ("sort", "44-55-66", "SORT_CODE")]),
    ("NHS {nhs}, DOB {dob}.",
     [("nhs", "943 476 9999", "NHS_NO"),
      ("dob", "25/12/1990", "DOB")]),
    ("Passport {passport} and SSN {ssn}.",
     [("passport", "111222333", "PASSPORT_UK"),
      ("ssn", "001-01-0001", "SSN")]),
    ("This is {name} speaking, my email is {email}.",
     [("name", "Nikhil Chopra", "PERSON"),
      ("email", "nikhil.chopra@example.net", "EMAIL")]),
    ("Please send it to {email} or call {phone}.",
     [("email", "imran.ali@workmail.co.uk", "EMAIL"),
      ("phone", "020 7946 0777", "PHONE_UK")]),
    ("Postcode {postcode} and phone {phone}.",
     [("postcode", "B1 1AA", "POSTCODE_UK"),
      ("phone", "+44 7700 900666", "PHONE_UK")]),
    ("My SSN is {ssn}.",
     [("ssn", "666-06-6666", "SSN")]),
    ("The invoice total is 45.50 for two items.",
     []),
    ("Order number 98765 arrived yesterday.",
     []),
    ("The meeting is at 10am on Friday, bring the notes.",
     []),
    ("Please transfer 500 pounds to the usual account.",
     []),
    ("The train leaves platform 2 at 09:30.",
     []),
]

# Holdout set, frozen 24 Nov 2026 (H1-H10), extended for v2 4 Dec 2026
# (H11-H30). SSN cases the dev set lacks, plus negatives that must
# not fire. SSN values are example numbers, card values are
# Luhn-valid test numbers, none of them real.
HOLDOUT_CASES = [
    ("My SSN is {ssn}.",
     [("ssn", "123-45-6789", "SSN")]),
    ("SSN {ssn} and card {card}.",
     [("ssn", "078-05-1120", "SSN"),
      ("card", "4242 4242 4242 4242", "CARD_NO")]),
    ("Call {name} on {phone}, her card is {card}.",
     [("name", "Divya Khan", "PERSON"),
      ("phone", "07700 900999", "PHONE_UK"),
      ("card", "5555 5555 5555 4444", "CARD_NO")]),
    ("My card {card} expires 12/28.",
     [("card", "378282246310005", "CARD_NO")]),
    ("Passport {passport}, born {dob}, SSN {ssn}.",
     [("passport", "999888777", "PASSPORT_UK"),
      ("dob", "05/05/1975", "DOB"),
      ("ssn", "078-05-1120", "SSN")]),
    ("Order number 123456789 arrived today.",
     []),
    ("The meeting is on 30/08/1994, bring the slides.",
     []),
    ("My sort code is {sort}.",
     [("sort", "12-34-56", "SORT_CODE")]),
    ("{name} emailed from {email} about the refund.",
     [("name", "Kiran Joshi", "PERSON"),
      ("email", "kiran.joshi@example.com", "EMAIL")]),
    ("IBAN {iban} and NHS {nhs}.",
     [("iban", "FR1420041010050500013M02606", "IBAN"),
      ("nhs", "943 476 5870", "NHS_NO")]),
    # v2 additions (H11-H30): new templates, 3 SSN cases, 3 bare names, 5 negatives.
    ("SSN {ssn} is on the application.",
     [("ssn", "219-09-9999", "SSN")]),
    ("Her SSN {ssn}, card {card}.",
     [("ssn", "666-06-6666", "SSN"),
      ("card", "3530 1113 3330 0000", "CARD_NO")]),
    ("{name} rang about the refund.",
     [("name", "Sara Das", "PERSON")]),
    ("Born {dob}, card {card}.",
     [("dob", "11/11/1977", "DOB"),
      ("card", "6011 1111 1111 1117", "CARD_NO")]),
    ("The claim number 123456789 is still open.",
     []),
    ("Passport {passport} for {name}.",
     [("passport", "246813579", "PASSPORT_UK"),
      ("name", "Imran Ali", "PERSON")]),
    ("Call me on {phone}, my NHS is {nhs}.",
     [("phone", "07700 900777", "PHONE_UK"),
      ("nhs", "943 476 2468", "NHS_NO")]),
    ("My email is {email}, postcode {postcode}.",
     [("email", "tara.kapoor@workmail.co.uk", "EMAIL"),
      ("postcode", "G1 1AA", "POSTCODE_UK")]),
    ("Sort {sort} and account {account} for the refund.",
     [("sort", "65-43-21", "SORT_CODE"),
      ("account", "13572468", "ACCOUNT_NO")]),
    ("DOB {dob}, NHS {nhs}, SSN {ssn}.",
     [("dob", "09/09/1969", "DOB"),
      ("nhs", "943 476 1357", "NHS_NO"),
      ("ssn", "900-80-0001", "SSN")]),
    ("The delivery is due 12/06/2026, no signature needed.",
     []),
    ("{name} emailed about the invoice.",
     [("name", "Nikhil Chopra", "PERSON")]),
    ("IBAN {iban} and card {card}.",
     [("iban", "GB15WEST12345698765432", "IBAN"),
      ("card", "4242 4242 4242 4242", "CARD_NO")]),
    ("My name is {name}, SSN {ssn}.",
     [("name", "Tara Kapoor", "PERSON"),
      ("ssn", "123-45-6789", "SSN")]),
    ("Phone {phone} and postcode {postcode}.",
     [("phone", "020 7946 0888", "PHONE_UK"),
      ("postcode", "E1 6AN", "POSTCODE_UK")]),
    ("Order total 129.99, reference 12345678.",
     []),
    ("Mrs {name} phoned the office.",
     [("name", "Sara Das", "PERSON")]),
    ("Card {card} expires 03/29, SSN {ssn}.",
     [("card", "5500 0000 0000 0004", "CARD_NO"),
      ("ssn", "078-05-1120", "SSN")]),
    ("The invoice total is 250.00 for five items.",
     []),
    ("Please transfer 100 pounds to the usual account today.",
     []),
]


def _build(cases, split):
    """Build cases with gold spans by construction."""
    built = []
    for template, slots in cases:
        gold = []
        out = []
        parts = re.split(r"(\{[a-z0-9]+\})", template)
        for part in parts:
            if part.startswith("{") and part.endswith("}"):
                slot = part[1:-1]
                value, entity = next(
                    (v, e) for s, v, e in slots if s == slot)
                start = sum(len(p) for p in out)
                out.append(value)
                gold.append((start, start + len(value), entity))
            else:
                out.append(part)
        text = "".join(out)
        built.append({"text": text, "gold": gold, "split": split})
    return built


def build_dataset():
    """Dev plus holdout cases, in order, with gold spans."""
    return _build(DEV_CASES, "dev") + _build(HOLDOUT_CASES, "holdout")


def gold_values(case):
    """The original PII strings in one case, for the leak check."""
    return [case["text"][s:e] for s, e, _t in case["gold"]]


if __name__ == "__main__":
    data = build_dataset()
    dev = [c for c in data if c["split"] == "dev"]
    hold = [c for c in data if c["split"] == "holdout"]
    print(f"{len(data)} cases: {len(dev)} dev, {len(hold)} holdout")
    print(f"gold spans: dev {sum(len(c['gold']) for c in dev)}, "
          f"holdout {sum(len(c['gold']) for c in hold)}")
    for case in data[:2] + hold[:2]:
        print(case["text"])
        print(" ", case["gold"])

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PII Detector & Redactor — Project Guardian 2.0 (output format matched to example)
Usage:
    python3 detector_full_candidate_name.py iscp_pii_dataset.csv

Input CSV columns:
    record_id, Data_json  (Data_json is a JSON object as a string)

Output:
    redacted_output_candidate_full_name.csv with columns:
        record_id, redacted_data_json, is_pii
"""

import sys
import csv
import json
import re
from typing import Dict, Any, Tuple

# ---------------------------
# Regex patterns
# ---------------------------
RE_PHONE_10 = re.compile(r'(?<!\d)(?:\+?91[-\s]?)?((?:\d[\s-]?){10})(?!\d)')
RE_AADHAAR = re.compile(r'(?<!\d)((?:\d{4}[\s-]?){2}\d{4})(?!\d)')
RE_PASSPORT = re.compile(r'\b([A-PR-WY][0-9]{7})\b', re.IGNORECASE)
RE_UPI = re.compile(r'\b([a-zA-Z0-9.\-_]{2,})@([a-zA-Z]{2,})\b')
RE_EMAIL = re.compile(r'\b([a-zA-Z0-9._%+\-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b')
RE_PIN6  = re.compile(r'(?<!\d)(\d{6})(?!\d)')
RE_IPV4  = re.compile(r'\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b')

NAME_KEYS = {'name'}
FIRST_NAME_KEYS = {'first_name'}
LAST_NAME_KEYS  = {'last_name'}
ADDRESS_KEYS = {'address'}
CITY_KEYS = {'city'}
PIN_KEYS = {'pin_code'}
DEVICE_KEYS = {'device_id'}
IP_KEYS = {'ip_address'}

# ---------------------------
# Masking helpers
# ---------------------------
def _digits_only(s: str) -> str:
    return re.sub(r'\D+', '', s)

def mask_phone(match: re.Match) -> str:
    raw = match.group(1)
    digits = _digits_only(raw)
    if len(digits) != 10:
        return match.group(0)
    # keep first 2 and last 2, mask middle with X to make final length 10
    masked = digits[:2] + ('X' * (len(digits) - 4)) + digits[-2:]
    return masked

def mask_aadhaar(match: re.Match) -> str:
    return '[REDACTED_AADHAAR]'

def mask_passport(match: re.Match) -> str:
    return '[REDACTED_PASSPORT]'

def mask_upi(match: re.Match) -> str:
    psp = match.group(2)
    return '[REDACTED_UPI]@' + psp

def mask_email_generic(match: re.Match) -> str:
    local = match.group(1)
    domain = match.group(2)
    if len(local) <= 2:
        return '[REDACTED_EMAIL]@' + domain
    # keep first two characters of local part, then XXX, then @domain
    return local[:2] + 'XXX@' + domain

def mask_ipv4(_: re.Match) -> str:
    return '[REDACTED_IP]'

# Name masker: keep first letter then up to 3 X's (if token len>1)
def mask_name_token(tok: str) -> str:
    tok = tok.strip()
    if len(tok) <= 1:
        return 'X'
    # keep first letter, then up to 3 X's (consistent with example)
    num_x = 3
    return tok[0] + ('X' * num_x)

# ---------------------------
# Detection primitives
# ---------------------------
def has_full_name(value: str) -> bool:
    tokens = [t for t in re.findall(r"[A-Za-z]+", value)]
    return len(tokens) >= 2

def detect_atoms(obj: Dict[str, Any]) -> Dict[str, bool]:
    atoms = {
        'standalone_present': False,
        'phone_present': False,
        'aadhaar_present': False,
        'passport_present': False,
        'upi_present': False,
        'name_present': False,
        'email_present': False,
        'address_present': False,
        'city_present': False,
        'pin_present': False,
        'device_present': False,
        'ip_present': False
    }

    # Structured keys quick checks
    name_seen = False
    first_seen = False
    last_seen = False
    address_seen = False
    city_seen = False
    pin_seen = False

    for k, v in obj.items():
        k_low = str(k).lower()
        val = '' if v is None else str(v)

        if k_low in NAME_KEYS and has_full_name(val):
            name_seen = True
        if k_low in FIRST_NAME_KEYS and isinstance(v, str) and v.strip():
            first_seen = True
        if k_low in LAST_NAME_KEYS and isinstance(v, str) and v.strip():
            last_seen = True
        if k_low in ADDRESS_KEYS and isinstance(v, str) and v.strip():
            address_seen = True
        if k_low in CITY_KEYS and isinstance(v, str) and v.strip():
            city_seen = True
        if k_low in PIN_KEYS and RE_PIN6.search(str(v)):
            pin_seen = True
        if k_low in DEVICE_KEYS and isinstance(v, str) and v.strip():
            atoms['device_present'] = True
        if k_low in IP_KEYS and isinstance(v, str) and RE_IPV4.search(val):
            atoms['ip_present'] = True

        if RE_AADHAAR.search(val):
            atoms['aadhaar_present'] = True
        if RE_PASSPORT.search(val):
            atoms['passport_present'] = True
        if RE_UPI.search(val):
            atoms['upi_present'] = True
        if RE_EMAIL.search(val):
            atoms['email_present'] = True
        if RE_IPV4.search(val):
            atoms['ip_present'] = True
        for m in RE_PHONE_10.finditer(val):
            digits = _digits_only(m.group(1))
            if len(digits) == 10:
                atoms['phone_present'] = True
                break

    atoms['name_present'] = name_seen or (first_seen and last_seen)
    atoms['address_present'] = address_seen
    atoms['city_present'] = city_seen
    atoms['pin_present'] = pin_seen
    atoms['standalone_present'] = atoms['phone_present'] or atoms['aadhaar_present'] or atoms['passport_present'] or atoms['upi_present']

    return atoms

# ---------------------------
# Combinational logic
# ---------------------------
def record_is_pii(atoms: Dict[str,bool]) -> Tuple[bool,bool]:
    has_name = atoms['name_present']
    has_email = atoms['email_present']
    has_addr = atoms['address_present'] and atoms['city_present'] and atoms['pin_present']
    has_dev_ip = atoms['device_present'] or atoms['ip_present']
    count_B = sum([has_name, has_email, has_addr, has_dev_ip])
    combinational = count_B >= 2
    is_pii = atoms['standalone_present'] or combinational
    return is_pii, combinational

# ---------------------------
# Redaction engine
# ---------------------------
def redact_record(obj: Dict[str, Any], atoms: Dict[str,bool], combinational_is_pii: bool) -> Dict[str, Any]:
    def redact_text(s: str, key_hint: str = '') -> str:
        text = s

        # Always redact standalone atoms
        if atoms['phone_present']:
            text = RE_PHONE_10.sub(mask_phone, text)
        if atoms['aadhaar_present']:
            text = RE_AADHAAR.sub(mask_aadhaar, text)
        if atoms['passport_present']:
            text = RE_PASSPORT.sub(mask_passport, text)
        if atoms['upi_present']:
            text = RE_UPI.sub(mask_upi, text)

        # Conditional combinational redactions
        if combinational_is_pii:
            if atoms['email_present']:
                text = RE_EMAIL.sub(mask_email_generic, text)
            if atoms['device_present'] or atoms['ip_present']:
                text = RE_IPV4.sub(mask_ipv4, text)
            # Name fields (key hint)
            if key_hint in NAME_KEYS and atoms['name_present']:
                # Attempt to mask full name tokens
                tokens = re.findall(r"[A-Za-z]+", text)
                if len(tokens) >= 2:
                    # build masked version in approximate positions
                    def repl_name(m):
                        tok = m.group(0)
                        return mask_name_token(tok)
                    text = re.sub(r"[A-Za-z]+", repl_name, text, count=0)
                else:
                    # fallback: generic label
                    text = '[REDACTED_NAME]'
            if key_hint in FIRST_NAME_KEYS and atoms['name_present']:
                text = mask_name_token(text)
            if key_hint in LAST_NAME_KEYS and atoms['name_present']:
                text = mask_name_token(text)
            # Address combo: mask address and pin_code fields if combinational met
            if atoms['address_present'] and atoms['city_present'] and atoms['pin_present']:
                if key_hint in ADDRESS_KEYS:
                    text = '[REDACTED_ADDRESS]'
                if key_hint in PIN_KEYS:
                    text = '[REDACTED_PIN]'

        return text

    def walk(x: Any, key_hint: str = '') -> Any:
        if isinstance(x, dict):
            return {k: walk(v, str(k).lower()) for k, v in x.items()}
        elif isinstance(x, list):
            return [walk(v, key_hint) for v in x]
        elif isinstance(x, (str, int, float)):
            return redact_text(str(x), key_hint)
        else:
            return x

    return walk(obj)

# ---------------------------
# CSV Processing
# ---------------------------
def process_csv(in_path: str, out_path: str):
    with open(in_path, 'r', newline='', encoding='utf-8') as f_in, \
         open(out_path, 'w', newline='', encoding='utf-8') as f_out:
        reader = csv.DictReader(f_in)
        fieldnames = ['record_id', 'redacted_data_json', 'is_pii']
        writer = csv.DictWriter(f_out, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            rid = row.get('record_id', '')
            raw_json = row.get('Data_json', '{}')

            try:
                data_obj = json.loads(raw_json)
                if not isinstance(data_obj, dict):
                    data_obj = {'_value': data_obj}
            except Exception:
                data_obj = {'_value': raw_json}

            atoms = detect_atoms(data_obj)
            is_pii, comb_pii = record_is_pii(atoms)
            redacted_obj = redact_record(data_obj, atoms, comb_pii)
            out_json = json.dumps(redacted_obj, ensure_ascii=False, separators=(',', ':'))

            writer.writerow({
                'record_id': rid,
                'redacted_data_json': out_json,
                'is_pii': 'True' if is_pii else 'False'
            })

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_candidate_name.py iscp_pii_dataset.csv")
        sys.exit(1)
    in_csv = sys.argv[1]
    out_csv = 'redacted_output_candidate_full_name.csv'
    process_csv(in_csv, out_csv)
    print(f"[+] Wrote {out_csv}")

if __name__ == '__main__':
    main()


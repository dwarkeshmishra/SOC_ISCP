import re
import csv
import json
import sys

# ========== JSON CLEANER ==========
def fix_json_string(s):
    # Fix unquoted dates
    s = re.sub(r'(\"document_uploaded\" *: *)(\d{4}-\d{2}-\d{2})(?=[,}])', r'\1"\2"', s)
    # Remove any hanging extra quotes before }
    s = re.sub(r'"+}', '}', s)
    return s

# ========== PII DEFINITIONS ==========
RE_PHONE = re.compile(r'(?<!\\d)(\\d{10})(?!\\d)')
RE_AADHAR = re.compile(r'(?<!\\d)(\\d{12})(?!\\d)')
RE_PASSPORT = re.compile(r'\\b([A-PR-WYa-pr-wy][0-9]{7})\\b')
RE_UPI = re.compile(r'\\b[\\w\\.\\-]+@\\w+\\b')
EMAIL_REGEX = re.compile(r"[^@]+@[^@]+\\.[^@]+")

PII_FIELDS_STANDALONE = [
    'phone', 'aadhar', 'passport', 'upi_id'
]
COMBO_FIELDS = [
    'name', 'email', 'address', 'device_id', 'ip_address'
]

def mask_phone(phone):
    return phone[:2] + "XXXXXX" + phone[-2:]

def mask_aadhar(aadhar):
    return aadhar[:4] + "XXXX" + aadhar[-4:]

def mask_passport(passport):
    return passport[0] + "XXXXXX" + passport[-1]

def mask_upi(upi):
    parts = upi.split('@')
    return parts[0][:2] + "XXXX" + '@' + parts[1]

def mask_email(email):
    username, domain = email.split('@', 1)
    masked_user = username[0] + "XXX" if len(username) > 1 else "XXX"
    return masked_user + "@" + domain

def mask_name(name):
    if len(name.strip().split()) == 1:
        return name[0] + "XXX"
    parts = name.split()
    redacted = []
    for p in parts:
        if len(p) > 1:
            redacted.append(p[0] + "XXX")
        else:
            redacted.append("XXX")
    return " ".join(redacted)

def mask_address(address):
    return '[REDACTED_PII]'

def mask_ip(ip):
    return 'x.x.x.x'

def mask_device(device):
    return '[REDACTED_PII]'

def is_full_name(value):
    return isinstance(value, str) and len(value.strip().split()) >= 2

def process_row(json_obj):
    # --- Standalone PII detection ---
    found_pii = False
    redacted = dict(json_obj)

    # 1. Standalone Patterns
    for field in PII_FIELDS_STANDALONE:
        if field in json_obj:
            value = json_obj[field]
            if field == 'phone' and re.fullmatch(r'\\d{10}', str(value)):
                redacted[field] = mask_phone(str(value))
                found_pii = True
            elif field == 'aadhar' and re.fullmatch(r'\\d{12}', str(value)):
                redacted[field] = mask_aadhar(str(value))
                found_pii = True
            elif field == 'passport' and RE_PASSPORT.match(str(value)):
                redacted[field] = mask_passport(str(value))
                found_pii = True
            elif field == 'upi_id' and RE_UPI.match(str(value)):
                redacted[field] = mask_upi(str(value))
                found_pii = True

    # 2. Standalone Pattern in any field value
    for k, v in json_obj.items():
        vstr = str(v)
        if k not in redacted or redacted[k] == v:
            if re.fullmatch(r'\\d{10}', vstr):
                redacted[k] = mask_phone(vstr)
                found_pii = True
            elif re.fullmatch(r'\\d{12}', vstr):
                redacted[k] = mask_aadhar(vstr)
                found_pii = True
            elif RE_PASSPORT.match(vstr):
                redacted[k] = mask_passport(vstr)
                found_pii = True
            elif RE_UPI.match(vstr):
                redacted[k] = mask_upi(vstr)
                found_pii = True

    # --- Combinatorial PII detection ---
    combo_present = {f: False for f in COMBO_FIELDS}
    for field in COMBO_FIELDS:
        if field in json_obj:
            value = str(json_obj[field])
            if field == 'name' and is_full_name(value):
                combo_present['name'] = True
            elif field == 'address' and len(re.sub(r'\\W+', '', value)) >= 6:
                combo_present['address'] = True
            elif field == 'email' and EMAIL_REGEX.match(value):
                combo_present['email'] = True
            elif field in ['device_id', 'ip_address']:
                combo_present[field] = True

    combo_count = sum(combo_present.values())
    if combo_count >= 2:
        found_pii = True
        # redact all found
        for field, present in combo_present.items():
            if present and field in redacted:
                if field == 'email':
                    redacted[field] = mask_email(redacted[field])
                elif field == 'name':
                    redacted[field] = mask_name(redacted[field])
                elif field == 'address':
                    redacted[field] = mask_address(redacted[field])
                elif field == 'ip_address':
                    redacted[field] = mask_ip(redacted[field])
                elif field == 'device_id':
                    redacted[field] = mask_device(redacted[field])

    return redacted, found_pii

# ========== SCRIPT ENTRYPOINT ==========
def main():
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_candidate_name.py iscp_pii_dataset_-_Sheet1.csv")
        sys.exit(1)

    infile = sys.argv[1]
    outfile = 'redacted_output_candidate_full_name.csv'
    with open(infile, newline='', encoding='utf-8') as f, open(outfile, 'w', newline='', encoding='utf-8') as fout:
        rdr = csv.DictReader(f)
        fieldnames = ['record_id', 'redacted_data_json', 'is_pii']
        wrtr = csv.DictWriter(fout, fieldnames=fieldnames)
        wrtr.writeheader()

        for row in rdr:
            json_str = fix_json_string(row['data_json'])
            try:
                json_obj = json.loads(json_str)
            except Exception:
                # fallback: write as non-PII, keep data as is
                wrtr.writerow({
                    'record_id': row['record_id'],
                    'redacted_data_json': row['data_json'],
                    'is_pii': 'False'
                })
                continue
            redacted, found_pii = process_row(json_obj)
            wrtr.writerow({
                'record_id': row['record_id'],
                'redacted_data_json': json.dumps(redacted, ensure_ascii=False),
                'is_pii': str(found_pii)
            })

if __name__ == '__main__':
    main()

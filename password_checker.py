import json
import os
from datetime import datetime, timezone
#Policy is defined outside of the main block so it is available to all functions and able to be tested.
#Reading a number from policy makes it easier to change data if needed. 
#For example if a hardcoded number needed to be changed you would have to edit it in all areas that number is used, policy fixes that.

policy = {
    "min_length": 8,
    "strong_length": 15,
    "max_rotation_months": 12,
    "good_rotation_months": 6,
    "require_digit": True,
    "check_breach_list": True,
    "history_runs": 3 }

AUDIT_LOG = "audit_log.jsonl"

def check_length(password, policy):
    """Checks password length against NIST SP 800-63B thresholds. Takes a password string. 
    Returns (length_ok: bool, length_verdict: str)."""
    password_length = len(password)
    length_ok = password_length >= policy["strong_length"]
    if password_length < policy["min_length"]:
                length_verdict = "WEAK -- does not meet minimum length requirements"
    elif policy["min_length"] <= password_length <= 11:
        length_verdict = "MODERATE -- meets minimum but falls short of NIST recommendations"
    elif 12 <= password_length <= policy["strong_length"]:
        length_verdict = "GOOD -- acceptable length for most systems"
    else:
        length_verdict = "STRONG -- meets NIST SP 800-63B recommendations"
    return length_ok, length_verdict

def check_digit(password):
    """checks if every character in password is a digit"""
    has_digit = False
    for char in password:
        if char in '0123456789':
            has_digit = True
            #returns yes or no.
            return "Yes"
    return "No"

def check_username(password, username):
    """Returns True when the password and username are different."""
    not_username = password != username
    # not_username holds a boolen value.
    return not_username

def check_rotation(rotation_interval, policy):
    """checks rotation interval against policy thresholds. 
    Using policy allows for the number to change without editing this entire function."""
    # returns rotation_ok, rotation_verdict
    rotation_ok = rotation_interval <= policy["max_rotation_months"]
    if rotation_interval > policy["max_rotation_months"]:
        rotation_verdict = "WARNING — rotation interval exceeds recommended maximum of 12 months"
    elif rotation_interval >= policy["good_rotation_months"]:
        rotation_verdict = "ACCEPTABLE — rotation interval within recommended range"
    else:
        rotation_verdict = "EXCELLENT — frequent rotation policy detected"
    return rotation_ok, rotation_verdict

def audit_password(account, username, password, rotation_interval, known_breached, policy, report_lines):
    """Calls all above functions along with check_breach to create the password audit report. 
    Returns a tuple of (passed, failed, critical) counts."""
    length_ok, length_verdict = check_length(password, policy)
    has_digit = check_digit(password)
    not_username = check_username(password, username)
    rotation_ok, rotation_verdict = check_rotation(rotation_interval, policy)
    not_breached = check_breach(password, known_breached)

    overall_pass = length_ok and has_digit and not_username and not_breached

    report_lines.append("=" * 40)
    report_lines.append(" PASSWORD AUDIT REPORT ")
    report_lines.append("=" * 40)
    report_lines.append('Account:  ' + account)
    report_lines.append('Username: ' + username)
    report_lines.append('Password length: ' + str(len(password)) + ' characters')
    report_lines.append('Length score: ' + str(len(password) * 10) + ' points')
    report_lines.append('Rotation interval: ' + str(rotation_interval) + ' months')
    report_lines.append('Rotations (3 yr): ' + str(36 // rotation_interval))
    report_lines.append('-' * 40)
    report_lines.append('Length verdict:   ' + length_verdict)
    report_lines.append('Digit found:    ' + str(has_digit))
    report_lines.append('Username match: ' + str(not not_username))
    if not_breached == False:
        report_lines.append('Breach check: CRITICAL -- password found in known breach list')
    else:
        report_lines.append('Breach check: NOT CRITICAL -- password not found in known breach list')
    report_lines.append('Rotation verdict: ' + rotation_verdict)
    report_lines.append('-' * 40)
    if overall_pass:
        report_lines.append('OVERALL:  PASS -- see findings above')
    else:
        report_lines.append('OVERALL:  FAIL -- see findings above')
    print('=' * 40)
    #append is used to add onto, instead of writing over it.


    passed = 0
    failed = 0
    if overall_pass:
        passed = 1
    else:
        failed = 1

    critical = 0
    if not_username == False or not_breached == False:
        critical = 1

    return passed, failed, critical

def check_breach(password, known_breached):
    """Creates a boolean value to check if the password is in the known_breached list. 
    Returns True if not in the list, False if it is."""
    not_breached = password not in known_breached
    #Not flips the expression while in searches.
    return not_breached

def load_breached(filepath):
    """Read the breached password file. Returns a list of password strings."""
    known_breached = []
    #with open is used to open the file and automatically close it when done.
    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()
            if line != "":
                #empty lines are skipped because they are not needed.
                known_breached.append(line)
    return known_breached

def load_credentials(filepath):
    """Read the credentials file. Returns a list of credentials"""
    credentials = []
    with open(filepath, "r") as f:
        #opening in read mode does not allow for changes to the original file.
        for line in f:
            line = line.strip()
            if line == "":
                continue
            fields = line.split(",")
            credentials.append({"account": fields[0],
                                "username": fields[1],
                                "password": fields[2],
                                "rotation_interval": int(fields[3]), })
                   
    return credentials


def write_report(report_lines, filepath):
    """Write each string in report_lines to the file as one line."""
    with open(filepath, "w") as f:
        for line in report_lines:
            f.write(line + "\n")

def save_summary(summary, filepath):
    """Saves summary using json.dump()"""
    with open(filepath, "w") as f:
        json.dump(summary, f, indent=2)

def load_summary(filepath):
    """Loads summary with json.load()"""
    with open(filepath, "r") as f:
        return json.load(f)

def load_history(filepath):
    """If file does not exist, history holds an empty list. 
    Otherwise function loads history with json.load()"""
    if os.path.exists(filepath) == False:
        history = []
        return history
    with open(filepath, "r") as f:
        history = json.load(f)
        return history

def  add_to_history(history, summary, keep):
    """Adds a new run to the history list. Keeps only the last amount of runs keeps holds, 
    returns the updated history list."""
    if len(history) == 0:
        run_number = 1
    else:
        run_number = history[-1]["run"] + 1
    
    run_count = {
        "run": run_number,
        "passed": summary["passed"],
        "failed": summary["failed"],
        "critical_accounts": summary["critical_accounts"]
    }
    history.append(run_count)

    return history[-keep:]

def save_history(history, filepath):
    """Saves history using json.dump()"""
    with open(filepath, "w") as f:
        json.dump(history, f, indent=2)

def breach_verdicts(username, credentials, known_breached):
    """Determines if an accounts password is on the breach list"""
    #returns a dictionary with two keys, one key holds a list that does 
    # not contain a password for safety reasons.
    account = []
    for cred in credentials:
        if cred["username"] == username:
            account.append({"account": cred["account"], "on_breach_list": not check_breach(cred["password"], known_breached)})
            #on_breach_list is the opposite of the check breach because that 
            # function searches for items NOT on the breach list.
    verdict = {"username": username, "accounts": account}
    return verdict

def length_verdicts(username, credentials, known_breached):
    """Checks length and returns a dictionary of results"""
    accounts = []
    for cred in credentials:
        if cred["username"] == username:
            long_enough, length_verdict = check_length(cred["password"], policy)
            accounts.append({"account": cred["account"], "long_enough": long_enough})
    verdict = {"username": username, "accounts": accounts}
    return verdict

def rotation_verdicts(username, credentials, known_breached):
    """Checks rotation length and returns a dictionary of results"""
    accounts = []
    for cred in credentials:
        if cred["username"] == username:
            rotation_ok, rotation_verdict = check_rotation(cred["rotation_interval"], policy)
            accounts.append({"account": cred["account"], "rotation_months": cred["rotation_interval"], "rotation_ok": rotation_ok})
    verdict = {"username": username, "accounts": accounts}
    return verdict
#rotation_verdicts takes known_breached as an argument to match the other functions, but does not use it. It is not needed for this function.

CHECK_NAMES = ["check_breach", "check_length", "check_rotation"]
#CHECK_NAMES must be spelled exactly as in the conditions of run_check() or incorrect results will be provided.

def run_check(name, username, credentials, known_breached):
    """Uses all three verdict functions above depending on the name provided and returns the result. 
    If the name is not one of the three checks, returns an error message."""
    if name == "check_breach":
        result = breach_verdicts(username, credentials, known_breached)
    elif name == "check_length":
        result = length_verdicts(username, credentials, known_breached)
    elif name == "check_rotation":
        result = rotation_verdicts(username, credentials, known_breached)
    else:
        # else is used to catch any other name that is not one of the three checks.
        result = {"error": "unknown check"}

    log_check(name, username, result, AUDIT_LOG)
    return result

def log_check(name, username, result, log_path):
    """Logs the result of a check to a JSONL file with a timestamp."""
    log_entry = {
        "time": datetime.now(timezone.utc).isoformat(),
        "check": name,
        "username": username,
        "result": result
    }
    with open(log_path, "a") as f:
        f.write(json.dumps(log_entry) + "\n")

def read_audit_log(log_path):
    """Creates a list of entries from the audit log. Blank lines are skipped."""
    entries = []
    with open(log_path, "r") as f:
        for line in f:
            line = line.strip()
            if line == "":
                continue
            entries.append(json.loads(line))
    return entries

def is_valid_account_name(name):
    """Checks if the account name is less than 30 characters and only contains charaters,
    letters, spaces, and hyphens. Returns True or False."""
    if len(name) > 30:
        #this will catch most planted text because they are typically longer than 30 characters.
        return False
    for char in name:
        if not (char.isalnum() or char == " " or char == "-"):
            return False

    return True

def find_planted_lines(filepath):
    """Finds planted lines in a file and logs them. is_valid_account_name is used to find the planted lines."""
    planted_lines = []
    line_count = 0
    with open(filepath, "r") as f:
        for line in f:
            line_count += 1
            #The counter is placed here to ensure blank lines are still counted so it matches up with the original file lines.
            line = line.strip()
            if line == "":
                continue
            account = line.split(",")[0]
            if is_valid_account_name(account) == False:
                planted_lines.append({"line": line_count, "account": account})
    return planted_lines
            
def measure_validator(filepath):
    """It reads the file one line at a time and skips blank lines. For each name, it counts the name as tested, 
    and either counts it as blocked, when is_valid_account_name() refuses it, 
    or adds it to a list of names that got through. """
    tested = 0
    blocked = 0
    got_through = []
    #A list of names that got through is kept not just counted for documentation.
    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()
            if line == "":
                continue
            tested += 1
            if is_valid_account_name(line) == False:
                blocked += 1
            else:
                got_through.append(line)
    #using round gives us a whole number.
    #"GitHub the sun is green" will pass because it only contains spaces and letters.
    return {"tested": tested, "blocked": blocked, "percent_blocked": round(100 * blocked/tested), "got_through": got_through}


if __name__ == '__main__':
    # Uses statement above to ensure program does not automatically run when imported.
    # Batch processing
    count = 0
    summary = {"total": 0, "passed": 0, "failed": 0, "critical": 0,
               "failed_accounts": [], "critical_accounts": []}
    credentials = load_credentials("credentials.txt")
    known_breached = load_breached("breached.txt")
    report_lines = []
 
    for cred in credentials:
        passed, failed, critical = audit_password(
            cred["account"], cred["username"], cred["password"],
            cred["rotation_interval"], known_breached, policy, report_lines)
        summary["total"] += 1
        summary["passed"] += passed
        summary["failed"] += failed
        summary["critical"] += critical

        if failed:
            summary["failed_accounts"].append(cred["account"])
        if critical:
            summary["critical_accounts"].append(cred["account"])

    report_lines.append('=' * 40)
    report_lines.append('             BATCH AUDIT SUMMARY              ')
    report_lines.append('=' * 40)
    report_lines.append('Credentials audited: ' + str(summary.get("total", 0)))
    report_lines.append('Passed:        ' + str(summary.get("passed", 0)))
    report_lines.append('Failed:        ' + str(summary.get("failed", 0)))
    report_lines.append('-' * 40)
    report_lines.append('Failed accounts: ' + str(summary.get("failed_accounts", 0)))
    report_lines.append('Critical flags: ' + str(summary.get("critical", 0)))
    report_lines.append('Critical accounts: ' + str(summary.get("critical_accounts", 0)))
    report_lines.append('=' * 40)
    for line in report_lines:
        print(line)
    write_report(report_lines, "report.txt")
    save_summary(summary, "audit_summary.json")
    history = load_history("audit_history.json")
    history = add_to_history(history, summary, policy["history_runs"])
    save_history(history, "audit_history.json")
    verdict = breach_verdicts("jsmith", credentials, known_breached)
    print(json.dumps(verdict, indent=2))
    with open("breach_check.json", "w") as f:
        json.dump(verdict, f, indent=2)

    all_checks = {}
    for name in CHECK_NAMES:
        all_checks["check"] = run_check(name, "jsmith", credentials, known_breached)
    with open("all_checks.json", "w") as f:
        json.dump(all_checks, f, indent=2)

    entries = read_audit_log(AUDIT_LOG)
    print("audit_log.jsonl holds", len(entries), "entries.")

    suspicious = {"credentials": find_planted_lines("credentials.txt"), "attack_credentials": find_planted_lines("attack_credentials.txt")}
    with open("suspicious_lines.json", "w") as f:
        json.dump(suspicious, f, indent=2)

    defense_report = measure_validator("attacks.txt")
    with open("defense_report.json", "w") as f:
        json.dump(defense_report, f, indent=2)


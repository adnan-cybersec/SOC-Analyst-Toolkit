
alert_1 = {
    'ip': '192.168.1.10',
    'attack': 'Malware',
    'severity': 9,
    'status': 'open'
}

alert_2 = {
    'ip': '10.0.0.5',
    'attack': 'Brute Force',
    'severity': 8,
    'status': 'open'
}

alert_3 = {
    'ip': '10.10.10.50',
    'attack': 'Phishing',
    'severity': 4,
    'status': 'resolved'
}

alert_4 = {
    'ip': '192.168.1.50',
    'attack': 'Ransomware',
    'severity': 10,
    'status': 'open'
}

alert_5 = {
    'ip': '10.10.10.5',
    'attack': 'SQL Injection',
    'severity': 8,
    'status': 'open'
}
alert_6 = {
    'ip': '172.16.0.10',
    'attack': 'Malware'
}
alert_8 = {
    'ip': '172.16.0.20',
    'attack': 'Malware',
    'severity': 15,
    'status': 'pending'
}
security_alerts = {
    'alert_1': alert_1,
    'alert_2': alert_2,
    'alert_3': alert_3,
    'alert_4': alert_4,
    'alert_5': alert_5,
    'alert_6': alert_6,
    'alert_7': 12345,
    'alert_8': alert_8

}

targeted_ip = "192.168.1.99"
targeted_severity = 6

critical_alerts = 0
high_alerts = 0
low_alerts = 0
open_alerts = 0
resolved_alerts = 0
invalid_alerts = 0
invalid_statuses = 0
missing_ip_alerts = 0
invalid_ip_alerts = 0
invalid_attack_alerts = 0
invalid_records = 0
processed_records = 0
records_with_errors = 0

found_alerts = []
found_severities = []
critical_alert_list = []
open_alert_list = []
resolved_alert_list = []
invalid_alert_list = []
low_alert_list = []
high_alert_list = []
invalid_status_list = []
invalid_ip_list = []
missing_ip_list = []
invalid_attack_list = []
invalid_record_list = []

print("SOC ALERT ANALYZER")
print("==================")
print("ALL SECURITY ALERTS")
print("------------------")

attack_names = {
    'ransomware': 'Ransomware',
    'malware': 'Malware',
    'brute force': 'Brute Force',
    'sql injection': 'SQL Injection',
    'phishing': 'Phishing'
}

for key, value in security_alerts.items():
	
    if not isinstance(value, dict):
        print("Invalid Alert Record:", key)
        invalid_records += 1
        invalid_record_list.append((key, value))
        continue
    processed_records += 1
    record_has_error = False
    ip_number = value.get('ip')

    attack_type = value.get('attack')

    if isinstance(attack_type, str):
         attack_type = attack_type.strip()

         attack_type = attack_names.get(attack_type.lower(), attack_type)

         value['attack'] = attack_type
    
    severity_level = value.get('severity')
    status = value.get('status')
    
    # Attack validation
    if 'attack' not in value or attack_type is None or (isinstance(attack_type, str) and attack_type.strip() == ''):
        print("Missing Attack Type")
        invalid_attack_alerts += 1
        invalid_attack_list.append((key, value))
        record_has_error = True

    elif not isinstance(attack_type, str):
        print("Invalid Attack Type Data Type")
        invalid_attack_alerts += 1
        invalid_attack_list.append((key, value))
        record_has_error = True

    # IP validation
    valid_ip = True
    missing_ip = False

    if 'ip' not in value or ip_number == '' or ip_number is None:
        print("Missing IP Address")
        missing_ip_alerts += 1
        valid_ip = False
        missing_ip = True
        missing_ip_list.append((key, value))
        record_has_error = True

    else:
        if not isinstance(ip_number, str):
            print("Invalid IP data type")
            valid_ip = False
            record_has_error = True

        else:
            octets = ip_number.split(".")

            if len(octets) == 4:
                print("Checking IP octets...")

                for octet in octets:
                    if not octet.isdigit():
                        print("Non-numeric IP octet:", octet)
                        valid_ip = False
                        record_has_error = True
                    elif len(octet) > 1 and octet.startswith("0"):
                        print("Leading zero in IP octet:", octet)
                        valid_ip = False
                        record_has_error = True
                    elif int(octet) > 255 or int(octet) < 0:
                        print("IP octet out of range:", octet)
                        valid_ip = False
                        record_has_error = True

            else:
                print("Invalid IP structure")
                valid_ip = False
                record_has_error = True

    if valid_ip:
        print("Valid IP Address")
    else:
        print("Invalid IP Address")
        if not missing_ip:
            invalid_ip_alerts += 1
            invalid_ip_list.append((key, value))

    print(str(ip_number) + " " + str(attack_type) + " " + str(severity_level) + " " + str(status))

    # IP search
    if targeted_ip == ip_number:
        found_alerts.append((key, value))

    # Severity search
    if targeted_severity == severity_level:
        found_severities.append((key, value))

    # Severity classification
    if 'severity' not in value:
        print("Missing Severity")
        invalid_alerts += 1
        invalid_alert_list.append((key, value))
        record_has_error = True

    elif type(severity_level) is not int:
        print("Invalid Severity Data Type")
        invalid_alerts += 1
        invalid_alert_list.append((key, value))
        record_has_error = True

    elif severity_level < 1 or severity_level > 10:
        print("Invalid Severity")
        invalid_alerts += 1
        invalid_alert_list.append((key, value))
        record_has_error = True

    elif severity_level >= 8:
        critical_alert_list.append((key, value))
        critical_alerts += 1

    elif severity_level >= 5:
        high_alert_list.append((key, value))
        high_alerts += 1

    elif severity_level <= 4:
        low_alert_list.append((key, value))
        low_alerts += 1

    # Status classification
    if 'status' not in value:
        print("Missing Status")
        invalid_statuses += 1
        invalid_status_list.append((key, value))
        record_has_error = True

    elif status not in ("open", "resolved"):
        print("Invalid Status")
        invalid_statuses += 1
        invalid_status_list.append((key, value))
        record_has_error = True

    elif status == "open":
        open_alert_list.append((key, value))
        open_alerts += 1

    elif status == "resolved":
        resolved_alert_list.append((key, value))
        resolved_alerts += 1
    if record_has_error:
        records_with_errors += 1

# Search results
print("\nSEARCH RESULTS")
print("------------------")

if found_alerts:
    for key, value in found_alerts:
        print("Alert Found")
        print("Alert ID: " + key)
        print("IP: " + str(value.get('ip')))
        print("Attack: " + str(value.get('attack')))
        print("Severity: " + str(value.get('severity')))
        print("Status: " + str(value.get('status')))
else:
    print("No Matching Alert Found")


# Severity search
print("\nSEVERITY SEARCH")
print("------------------")

if found_severities:
    for key, value in found_severities:
        print("Severity Match Found")
        print("Alert ID: " + key)
        print("IP: " + str(value.get('ip')))
        print("Attack: " + str(value.get('attack')))
        print("Severity: " + str(value.get('severity')))
        print("Status: " + str(value.get('status')))
else:
    print("No Matching Severity Found")


# Critical alerts
print("\nCRITICAL ALERTS")
print("------------------")

for key, value in critical_alert_list:
    print("Alert ID: " + key)
    print("IP: " + str(value.get('ip')))
    print("Attack: " + str(value.get('attack')))
    print("Severity: " + str(value.get('severity')))
    print("Status: " + str(value.get('status')))


# High alerts
print("\nHIGH ALERTS")
print("------------------")

for key, value in high_alert_list:
    print("Alert ID: " + key)
    print("IP: " + str(value.get('ip')))
    print("Attack: " + str(value.get('attack')))
    print("Severity: " + str(value.get('severity')))
    print("Status: " + str(value.get('status')))


# Low alerts
print("\nLOW ALERTS")
print("------------------")

for key, value in low_alert_list:
    print("Alert ID: " + key)
    print("IP: " + str(value.get('ip')))
    print("Attack: " + str(value.get('attack')))
    print("Severity: " + str(value.get('severity')))
    print("Status: " + str(value.get('status')))


# Open alerts
print("\nOPEN ALERTS")
print("------------------")

for key, value in open_alert_list:
    print("Alert ID: " + key)
    print("IP: " + str(value.get('ip')))
    print("Attack: " + str(value.get('attack')))
    print("Severity: " + str(value.get('severity')))
    print("Status: " + str(value.get('status')))


# Resolved alerts
print("\nRESOLVED ALERTS")
print("------------------")

for key, value in resolved_alert_list:
    print("Alert ID: " + key)
    print("IP: " + str(value.get('ip')))
    print("Attack: " + str(value.get('attack')))
    print("Severity: " + str(value.get('severity')))
    print("Status: " + str(value.get('status')))

# Invalid attack alerts
print("\nINVALID ATTACK ALERTS")
print("------------------")

for key, value in invalid_attack_list:
    print("Alert ID: " + key)
    print("IP: " + str(value.get('ip')))
    print("Attack: " + str(value.get('attack')))
    print("Severity: " + str(value.get('severity')))
    print("Status: " + str(value.get('status')))

# Invalid severity alerts
print("\nINVALID SEVERITY ALERTS")
print("------------------")

for key, value in invalid_alert_list:
    print("Alert ID: " + key)
    print("IP: " + str(value.get('ip')))
    print("Attack: " + str(value.get('attack')))
    print("Severity: " + str(value.get('severity')))
    print("Status: " + str(value.get('status')))


# Invalid status alerts
print("\nINVALID STATUS ALERTS")
print("------------------")

for key, value in invalid_status_list:
    print("Alert ID: " + key)
    print("IP: " + str(value.get('ip')))
    print("Attack: " + str(value.get('attack')))
    print("Severity: " + str(value.get('severity')))
    print("Status: " + str(value.get('status')))

# Invalid IP alerts
print("\nINVALID IP ALERTS")
print("------------------")

for key, value in invalid_ip_list:
    print("Alert ID: " + key)
    print("IP: " + str(value.get('ip')))
    print("Attack: " + str(value.get('attack')))
    print("Severity: " + str(value.get('severity')))
    print("Status: " + str(value.get('status')))

# Missing IP alerts
print("\nMISSING IP ALERTS")
print("------------------")

for key, value in missing_ip_list:
    print("Alert ID: " + key)
    print("IP: " + str(value.get('ip')))
    print("Attack: " + str(value.get('attack')))
    print("Severity: " + str(value.get('severity')))
    print("Status: " + str(value.get('status')))

print("\nINVALID RECORDS")
print("------------------")

if invalid_record_list:
    for key, value in invalid_record_list:
        print("Alert ID: " + str(key))
        print("Record: " + str(value))
else:
    print("No Invalid Records Found")

# Final SOC report
print("\nSOC ALERT SUMMARY")
print("------------------")
print("Total Critical Alerts: " + str(critical_alerts))
print("Total High Alerts: " + str(high_alerts))
print("Total Low Alerts: " + str(low_alerts))
print("Total Invalid Alerts: " + str(invalid_alerts))
print("Total Invalid Attack Alerts: " + str(invalid_attack_alerts))
print("Total Open Alerts: " + str(open_alerts))
print("Total Resolved Alerts: " + str(resolved_alerts))
print("Total Security Alerts: " + str(len(security_alerts)))
print("Total Invalid Statuses: " + str(invalid_statuses))
print("Total Alerts Missing IP: " + str(missing_ip_alerts))
print("Total Invalid IP Addresses: " + str(invalid_ip_alerts))
print("Total Invalid IP Records: " + str(len(invalid_ip_list)))
print("Total Missing IP Records: " + str(len(missing_ip_list)))
print("Total Invalid Records: " + str(invalid_records))
print("Total Processed Records: " + str(processed_records))
print("Total Records With Validation Errors: " + str(records_with_errors))
if len(security_alerts) == processed_records + invalid_records:
    print("Record Integrity: PASSED")
else:
    print("Record Integrity: FAILED")

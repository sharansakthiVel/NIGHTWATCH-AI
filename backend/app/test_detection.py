from detection import detect_brute_force

logs = [
    {"user": "Ravi", "timestamp": "2026-12-22T10:00:00", "status": "failed"},
    {"user": "Ravi", "timestamp": "2026-12-22T10:02:00", "status": "failed"},
    {"user": "Ravi", "timestamp": "2026-12-22T10:04:00", "status": "failed"},
    {"user": "Ravi", "timestamp": "2026-12-22T10:06:00", "status": "failed"},
    {"user": "Ravi", "timestamp": "2026-12-22T10:08:00", "status": "failed"},
]

result = detect_brute_force(logs)

print("NIGHTWATCH DETECTION RESULT:")
print(result)
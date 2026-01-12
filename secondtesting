import os
import subprocess
import pefile
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score



suspicious_strings = [
    "eval(", "exec(", "os.system(", "rm -rf", "del ", "base64.b64decode", 
    "wget", "curl", "powershell", "cmd.exe", "keylogger", "backdoor", 
    "reverse shell", "trojan", "worm", "virus", "exploit", "payload", 
    "password", "privilege escalation", "rootkit", "cryptojacking", 
    "phishing", "inject", "meterpreter", "emotet"
]

suspicious_funcs = [
    "WinExec", "CreateRemoteThread", "OpenProcess", "VirtualAllocEx", 
    "WriteProcessMemory", "ReadProcessMemory", "CreateProcess",
    "DeleteFile", "WriteFile", "ReadFile", "GetProcAddress", 
    "SetWindowsHookEx", "socket", "connect", "send", "recv", 
    "bind", "listen", "accept", "IsDebuggerPresent", "VirtualProtect", 
    "CryptEncrypt", "CryptDecrypt", "GetComputerName", "GetUserName"
]

def analyze(file_path):
    try:
        pe = pefile.PE(file_path)
        str_count = 0
        func_count = 0
        funcs_found = []

        strings = subprocess.run(["strings", file_path], capture_output=True, text=True)
        strings = strings.stdout.splitlines()
        for s in strings:
            if s in suspicious_strings:
                str_count += 1

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for dll in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in dll.imports:
                    if imp.name:
                        name = imp.name.decode(errors="ignore")
                        if name not in funcs_found:
                            funcs_found.append(name)

        for f in funcs_found:
            if f in suspicious_funcs:
                func_count += 1

        return {
            "name": os.path.basename(file_path),
            "str_count": str_count,
            "func_count": func_count,
            "score": str_count + func_count
        }

    except:
        return None

all_files = []

for folder, label in [("./Malware files", 1), ("./benign files", 0)]:
    if os.path.exists(folder):
        for entry in os.scandir(folder):
            if entry.is_file():
                info = analyze(entry.path)
                if info:
                    info["label"] = label
                    all_files.append(info)

Testing_files = []

for folder in [("./Testing files")]:
    if os.path.exists(folder):
        for entry in os.scandir(folder):
            if entry.is_file():
                info = analyze(entry.path)
                if info:
                    Testing_files.append(info)


df = pd.DataFrame(all_files)
testing_df = pd.DataFrame(Testing_files)
X_testing = testing_df[["str_count", "func_count", "score"]]


X = df[["str_count", "func_count", "score"]]
y = df["label"]

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=60)

model = RandomForestClassifier(n_estimators=55, random_state=60)
model.fit(X_train, y_train)

predictions = model.predict(X_test)

y_pred_testing = model.predict(X_testing)

accuracy = accuracy_score(y_test, y_pred_testing)

precision_benign = precision_score(y_test, y_pred_testing, pos_label=0, zero_division=0)
recall_benign = recall_score(y_test, y_pred_testing, pos_label=0, zero_division=0)
f1_benign = f1_score(y_test, y_pred_testing, pos_label=0, zero_division=0)


precision_malware = precision_score(y_test, y_pred_testing, pos_label=1, zero_division=0)
recall_malware = recall_score(y_test, y_pred_testing, pos_label=1, zero_division=0)
f1_malware = f1_score(y_test, y_pred_testing, pos_label=1, zero_division=0)


print("\nMyResults:\n")
print("Class 0 (Benign)")
print("Precision:", round(precision_benign, 2))
print("Recall:", round(recall_benign, 2))
print("F1-score:", round(f1_benign, 2))

print("\nClass 1 (Malware)")
print("Precision:", round(precision_malware, 2))
print("Recall:", round(recall_malware, 2))
print("F1-score:", round(f1_malware, 2))


malware_files = []
benign_files = []

for index, row in df.iterrows():
    features = pd.DataFrame([[row["str_count"], row["func_count"], row["score"]]], 
                           columns=["str_count", "func_count", "score"])
    pred = model.predict(features)[0]
    if pred == 1:
        malware_files.append(row["name"])
    else:
        benign_files.append(row["name"])

print("\nMalware Files:")
for m in malware_files:
    print(m)

print("\nBenign Files:")
for b in benign_files:
    print(b)

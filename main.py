from collections import Counter, defaultdict
import re

# Defines what events are being searched for

event_patterns = {
    "Failed authentication":r"Failed password",
    "Successful authentication":r"Accepted password",
    "Invalid user":r"Invalid user",
    "Failed key authentication":r"Failed publickey",
    "Successful key authentication":r"Accepted publickey"
}

extraction_patterns ={
    "FAILED":r"Failed password for (?:invalid user )?(\S+) from (\d{1,3}(?:\.\d{1,3}){3})",
    "SUCCESS":r"Accepted password for (\S+) from (\d{1,3}(?:\.\d{1,3}){3})"
}

events = Counter()
ip_count = Counter()
user_attempts = defaultdict(Counter)

def analyse_log():

    #Looks at every line and performs a regex search to see if it matches any of the event patterns
    
    with open("OpenSSH_2k.log", "r") as file:
        for line in file:
            for event, pattern in event_patterns.items():

                if re.search(pattern, line):
                    events[event] += 1

        file.seek(0)

        for line in file:

            for event, pattern in extraction_patterns.items():

                match = re.search(pattern,line)

                if match:
                    username = match.group(1)
                    ip_address = match.group(2)

                    if event == "FAILED":
                        ip_count[ip_address] += 1
                        user_attempts[ip_address][username] += 1
                        
        return ip_count

def failed_ip(ip_count):
    for ip, count in ip_count.items():
        print(f"{ip}: {count} failed attempts")


def brute_force_attempt(ip_count):
    for ip, count in sorted(ip_count.items(), key=lambda item: item[1], reverse = True):
    
            if count <= 4:
                print(f"LOW: {count} Failed attempts from {ip}")
            elif count > 4 and count  <= 19:
                print(f"MEDIUM: {count} Failed attempts from {ip}")
            elif count > 19 and count <= 50:
                print(f"HIGH: {count} Failed attempts from {ip}")
            else:
                print(f"CRITICAL: {count} Failed attempts from {ip}")
    print("\n")

def user_analysis(user_attempts):
    for ip, usernames in user_attempts.items():
         if len(usernames) >= 5:
                print(f"Warning: {ip} has attempted login from {len(usernames)} different usernames")
                for username, count in usernames.most_common():
                    print(f"    {username}: {count} failed attempts")
                print("\n")

    
                         
analyse_log()
brute_force_attempt(ip_count)
user_analysis(user_attempts)


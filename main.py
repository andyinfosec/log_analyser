from collections import Counter
import re

# Defines what events are being searched for

event_patterns = {
    "Failed authentication":r"Failed password",
    "Successful authentication":r"Accepted password",
    "Invalid user":r"Invalid user",
    "Failed key authentication":r"Failed publickey",
    "Successful key authentication":r"Accepted publickey"
}

events = Counter()

def analyse_log():

    #Looks at every line and performs a regex search to see if it matches any of the event patterns
    
    with open("OpenSSH_2k.log", "r") as file:
        for line in file:
            for event, pattern in event_patterns.items():

                if re.search(pattern, line):
                    events[event] += 1

        print(events)

        
analyse_log()

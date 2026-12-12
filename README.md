# Python SSH log analyser

## Overview

A Python based cybersecurity project designed to analyse SSH authenication logs and identify potential suspicious activity. The application processes log enteries, tracks failed login attempts by IP address, and generates prioritised security alerts.

## Features
- Parses SSH authentication logs using regular expressions
- Identifies failed login attempts
- Tracks failed login attempts by IP address
- Uses frequency counting to identify repeated suspicious activity
- Catagorises and prioritises security alerts
- Displays critical alerts before lower priority alerts

## Technologies used
- Python 3
- re - Regular expressions for extracting and matching log patterns
- collections.Counter - Counting and analysing repeated events and IP addresses
- Git and GitHub - Version control and project management

## Skills demonstrated
- Python programming and file handling
- Log parsing and regular expressions
- Data analysis using collections and frequency counting
- Identifying suspicious authentication patterns
- Debugging and problem solving
- Version control and technical documentation

## Status
Currently in development

## Installation and Usage 
1. Clone the repository:

`git clone https://github.com/andyinfosec/log_analyser.git`

2. Navigate to the project directory

`cd log_analyser`

3. Run the application

`python3 main.py`

## Disclaimer

This project is intended for educational purposes only


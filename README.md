# LOGSENTRY
A Python based Security Log Analysis and Investigation System
# LOGSENTRY

### Security Log Analysis & Investigation System

LOGSENTRY is a project I made while learning cybersecurity and Python.

The main idea behind this project is to check security log files and find unusual login activities, especially repeated failed login attempts.

I wanted to make something simple that can help beginners understand how security logs are checked.

## What can it do?

- Upload CSV log files.
- Check failed and successful login events.
- Count failed login attempts from different IP addresses.
- Show High, Medium, and Low risk levels.
- Display security alerts.
- Investigate IP addresses.
- Download reports in PDF and CSV format.

## Tools I used

- Python
- Streamlit
- Pandas

## How it works

First, the user uploads a CSV log file. LOGSENTRY reads the data and checks login activities. It counts failed attempts and shows the results on a dashboard.

It also gives basic risk levels based on the number of failed attempts.

## Why I made this project

I made LOGSENTRY to improve my Python skills and learn more about security log analysis. It also helped me understand how basic suspicious login activities can be identified.

## Note

This is a learning project, not a complete security monitoring system. The risk levels are based on simple rules and do not prove that an IP address is malicious.

## Project Status

This project is still part of my cybersecurity learning journey. I plan to improve it as I learn more.

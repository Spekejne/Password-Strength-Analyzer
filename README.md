Password Strength Analyzer 

A professional-grade Password Strength Analyzer written in Python that evaluates password security using entropy calculation, rule-based scoring, crack-time estimation, and actionable feedback.

This tool simulates real-world password security analysis used in cybersecurity and authentication systems.

Features:

Entropy-based strength calculation (mathematical security measurement)

Rule-based scoring system (security best practices compliance)

Estimated brute-force crack time calculation

Character variety analysis to penalize repetitive passwords

Detection of common weak passwords

Detailed feedback and improvement recommendations

Professional CLI interface

Modular, clean, and reusable architecture

Fully documented with docstrings and type hints

How It Works:

The analyzer evaluates passwords using multiple security factors:

1. Entropy Calculation

Entropy measures password unpredictability using:

entropy = length × log₂(character_set_size) × variety_bonus

Higher entropy = harder to crack.

Character sets include:

Lowercase letters (26)

Uppercase letters (26)

Digits (10)

Special characters (~32)

A variety bonus penalizes repetitive passwords.

2. Rule-Based Score

Passwords are evaluated for:

Length

Lowercase letters

Uppercase letters

Digits

Special characters

This ensures compliance with real-world password policies.

3. Crack Time Estimation

Assumes attacker speed of:

1,000,000,000 guesses per second

Estimated crack time is converted into:

seconds

minutes

hours

days

years

4. Strength Classification

Passwords are classified as:

Very Weak

Weak

Moderate

Strong

Very Strong

Based primarily on entropy, adjusted by score.

Example Output:
========================================
Password Strength Analyzer
Professional Security Evaluation Tool
========================================

Enter your password (or q to quit): MyP@ssw0rd123!

Results:
Strength: Strong
Entropy: 78.42 bits
Estimated crack time: 9.24 years

Recommendations:
- Use at least 16 characters for even better security
----------------------------------------
Installation
Requirements:

Python 3.10+

No external libraries required.

Run the program
python password_analyzer.py
Project Structure
password_analyzer.py
README.md

Core components:

entropy calculation

score calculation

crack time estimation

strength evaluation

feedback generation

CLI interface

Security Concepts Demonstrated

This project demonstrates real cybersecurity concepts:

Entropy and brute-force resistance

Password complexity analysis

Attack simulation modeling

Defensive security design

Secure coding practices

Skills Demonstrated

This project showcases:

Python programming

Regular expressions

Mathematical modeling

Clean code architecture

CLI application design

Documentation and type hints

Security-focused development

Example Use Cases

Security tools

Authentication systems

Password managers

Cybersecurity education

Portfolio demonstration

Future Improvements

Possible upgrades:

GUI version (Tkinter or PyQt)

Web app version (Flask or FastAPI)

Integration with breach databases (HaveIBeenPwned API)

Configurable security policies

Export results to file

Unit tests

Author

Stanisław Rocławski
GitHub: https://github.com/Spekejne

License

MIT License

Why This Project Matters

Weak passwords are one of the most common security vulnerabilities.
This tool demonstrates how modern systems evaluate password strength using both mathematical and rule-based analysis.

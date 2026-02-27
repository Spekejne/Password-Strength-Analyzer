import re
import math

GUESSES_PER_SECOND = 1_000_000_000
MAX_ENTROPY_DISPLAY = 200

def check_length(password: str) -> int:
    """
       Evaluate password length and return a score contribution.

       Scoring:
           < 8 characters  -> 0 points
           8–11 characters -> 1 point
           12–15 characters -> 2 points
           16+ characters  -> 3 points

       Args:
           password (str): The password string to evaluate.

       Returns:
           int: Length-based score.
    """
    length = len(password)
    if length < 8:
        return 0

    if 8 <= length <= 11:
        return 1

    if 12 <= length <= 15:
        return 2

    else:
        return 3

def check_lowercase(password: str) -> int:
    """
        Check whether the password contains at least one lowercase letter.

        Args:
            password (str): The password string to evaluate.

        Returns:
            int: 1 if lowercase exists, otherwise 0.
    """
    if re.search("[a-z]", password):
        return 1
    else:
        return 0

def check_uppercase(password: str) -> int:
    """
        Check whether the password contains at least one uppercase letter.

        Args:
            password (str): The password string to evaluate.

        Returns:
            int: 1 if uppercase exists, otherwise 0.
    """
    if re.search("[A-Z]", password):
        return 1
    else:
        return 0

def check_digits(password: str) -> int:
    """
        Check whether the password contains at least one digit.

        Args:
            password (str): The password string to evaluate.

        Returns:
            int: 1 if digits exist, otherwise 0.
    """
    if re.search("[0-9]", password):
        return 1
    else:
        return 0

def check_special(password: str) -> int:
    """
        Check whether the password contains at least one special character.

        Args:
            password (str): The password string to evaluate.

        Returns:
            int: 1 if special character exists, otherwise 0.
    """
    if re.search("[^a-zA-Z0-9]", password):
        return 1
    else:
        return 0

def calculate_entropy(password: str) -> float:
    """
        Calculate password entropy in bits.

        Entropy is computed as:
            length * log2(character_set_size) * variety_bonus

        The variety bonus accounts for character uniqueness to penalize
        repetitive passwords.

        Args:
            password (str): The password string to evaluate.

        Returns:
            float: Estimated entropy in bits.
    """
    charset_size = 0
    length = len(password)
    unique_chars = len(set(password))
    variety_bonus = min(unique_chars / length, 1.0)

    if check_lowercase(password) == 1:
        charset_size += 26

    if check_uppercase(password) == 1:
        charset_size += 26

    if check_digits(password) == 1:
        charset_size += 10

    if check_special(password) == 1:
        charset_size += 32

    if charset_size == 0:
        return 0

    entropy =  length * math.log2(charset_size) * variety_bonus
    return entropy

def evaluate_strength(score: int, entropy: float) -> str:
    """
        Determine password strength classification based on entropy
        and rule-based score.

        Entropy determines the base strength, while score can downgrade
        overly simple but long passwords.

        Args:
            score (int): Rule-based compliance score.
            entropy (float): Calculated entropy value.

        Returns:
            str: Strength classification.
    """
    if entropy < 28:
        strength = "Very Weak"

    elif entropy < 36:
        strength = "Weak"

    elif entropy < 60:
        strength = "Moderate"

    elif entropy < 128:
        strength = "Strong"

    else:
        strength = "Very Strong"

    if score <= 2 and strength in ("Strong", "Very Strong"):
        strength ="Moderate"



    return strength

def get_feedback(password: str) -> list[str]:
    """
        Generate security recommendations to improve password strength.

        This function analyzes the password and identifies missing security
        components such as insufficient length or lack of character variety.
        It returns actionable suggestions to help the user create a stronger password.

        Feedback may include recommendations to:
            - Increase password length
            - Add lowercase letters
            - Add uppercase letters
            - Add numeric digits
            - Add special characters

        If the password meets all recommended criteria, positive feedback is returned.

        Args:
            password (str): The password string to evaluate.

        Returns:
            list[str]: A list of feedback messages containing security recommendations.
                       If no issues are found, the list will contain a positive message.
    """
    feedback = []

    if check_length(password) == 1:
        feedback.append("Use at least 12 characters for better security")

    if check_length(password) == 2:
        feedback.append("Use at least 16 characters for even better security")

    if check_lowercase(password) == 0:
        feedback.append("Add at least one lowercase letter")

    if check_uppercase(password) == 0:
        feedback.append("Add at least one uppercase letter")

    if check_digits(password) == 0:
        feedback.append("Add at least one numeric digit")

    if check_special(password) == 0:
        feedback.append("Add at least one special character")

    if not feedback:
        feedback.append("Excellent password")

    return feedback

def estimate_crack_time(entropy: float) -> str:
    """
        Estimate brute-force crack time assuming 1 billion guesses per second.

        Converts seconds into a human-readable format (seconds, minutes,
        hours, days, or years).

        Args:
            entropy (float): Entropy value in bits.

        Returns:
            str: Estimated crack time.
    """
    combinations = 2 ** entropy
    time_seconds = combinations / GUESSES_PER_SECOND

    if time_seconds < 60:
        return f"{time_seconds:.2f} seconds"

    minutes = time_seconds / 60
    if minutes < 60:
        return f"{minutes:.2f} minutes"

    hours = minutes / 60
    if hours < 24:
        return f"{hours:.2f} hours"

    days = hours / 24
    if days < 365:
        return f"{days:.2f} days"

    years = days / 365
    return f"{years:.2f} years"

def calculate_score(password: str) -> int:
    """
        Calculate the rule-based security score of a password.

        This function evaluates the password against several security criteria:
            - Length
            - Presence of lowercase letters
            - Presence of uppercase letters
            - Presence of numeric digits
            - Presence of special characters

        Each satisfied condition contributes points to the total score.
        The score is used alongside entropy to determine overall password strength.

        Args:
            password (str): The password string to evaluate.

        Returns:
            int: Total score representing how many security criteria were met.
                 Higher scores indicate better compliance with password best practices.
    """
    score = 0
    score += check_length(password)
    score += check_lowercase(password)
    score += check_uppercase(password)
    score += check_digits(password)
    score += check_special(password)

    return score

def analyze_password(password: str) -> dict[str, int | float | str | list[str]]:
    """
        Perform full password security analysis.

        This includes:
            - Score calculation
            - Entropy calculation
            - Strength classification
            - Crack time estimation
            - Feedback generation
            - Common password detection

        Args:
            password (str): The password to analyze.

        Returns:
            The list of the results.
    """
    common_passwords = [
        "password",
        "123456",
        "12345678",
        "qwerty",
        "admin",
        "letmein"
    ]

    score = calculate_score(password)
    entropy = calculate_entropy(password)
    strength = evaluate_strength(score, entropy)
    crack_time = estimate_crack_time(entropy)
    feedback = get_feedback(password)

    if password.lower() in common_passwords:
        strength = "Very Weak"
        entropy = 0
        crack_time = "Instantly cracked"
        feedback.clear()
        feedback.append("This is a commonly used password")

    if entropy > MAX_ENTROPY_DISPLAY:
        crack_time = "Trillions of years"

    return {
        "score": score,
        "entropy": entropy,
        "strength": strength,
        "crack_time": crack_time,
        "feedback": feedback
    }

def display_results(results: dict) -> None:
    """
        Display password analysis results in a formatted CLI output.

        Args:
            results (dict): Dictionary containing password analysis results.
    """
    print("\nResults:")
    print(f"Strength: {results["strength"]}")
    print(f"Entropy: {results["entropy"]:.2f} bits")
    print(f"Estimated crack time: {results["crack_time"]}")

    print("\nRecommendations:")
    for message in results["feedback"]:
        print(f"- {message}")

    print("-" * 40)

def print_banner() -> None:
    """
        Display the application banner for the Password Strength Analyzer CLI tool.

        This function prints a formatted header that introduces the program
        and provides a clear visual separation between the application startup
        and user interaction. It improves usability and gives the tool a more
        professional command-line interface appearance.

        Returns:
            None
    """
    print("=" * 40)
    print("Password Strength Analyzer")
    print("Professional Security Evaluation Tool")
    print("=" * 40)

def main():
    """
        Run the Password Strength Analyzer CLI tool.
        Handles user input and displays analysis results.
    """
    print_banner()
    while True:
        password = input("\nEnter your password (or q to quit): ")

        if password.lower() == "q":
            print("Exiting Password Analyzer.")
            break

        if not password:
            print("Password cannot be empty.")
            continue

        results = analyze_password(password)

        display_results(results)


if __name__ == '__main__':
    main()

import os

from dotenv import load_dotenv
from openai import OpenAI, RateLimitError

load_dotenv()

api_key = os.getenv("OPENAI_API_KEY")

client = OpenAI(api_key=api_key) if api_key else None


FALLBACK_EXPLANATIONS = {
    "Hardcoded Secret": """
Vulnerability:
A sensitive value such as a password, API key, token, or secret is directly
stored in the source code.

Why it is dangerous:
Anyone who can access the source code may obtain the secret. Secrets can also
accidentally be committed to Git repositories or exposed in logs and backups.

How to fix:
Store sensitive values in environment variables or a dedicated secrets manager.

Safer example:
import os
password = os.getenv("PASSWORD")
""",

    "Dangerous Function": """
Vulnerability:
The code uses a dangerous dynamic execution function such as eval() or exec().

Why it is dangerous:
These functions can execute arbitrary Python code. If the input is controlled
by an attacker, this can lead to code execution and potentially full system
compromise.

How to fix:
Avoid eval() and exec(). Use explicit program logic or safe parsing methods.

Safer example:
import ast
value = ast.literal_eval(user_input)
""",

    "Command Injection Risk": """
Vulnerability:
The application uses os.system() to execute an operating-system command.

Why it is dangerous:
If attacker-controlled data reaches the command, an attacker may be able to
execute arbitrary operating-system commands.

How to fix:
Avoid os.system(). Use safer APIs and validate all external input.

Safer example:
import subprocess
subprocess.run(["ls", "-l"], check=True)
""",

    "Dangerous Subprocess": """
Vulnerability:
The application uses a subprocess function that can execute system commands.

Why it is dangerous:
Untrusted input passed to subprocess execution can potentially result in
command injection or unintended command execution.

How to fix:
Avoid shell execution, validate inputs, and pass commands as argument lists.

Safer example:
subprocess.run(["program", validated_argument], shell=False, check=True)
""",

    "Possible SQL Injection": """
Vulnerability:
The SQL query is constructed using string concatenation.

Why it is dangerous:
An attacker may manipulate input to change the SQL query and access, modify,
or delete database information.

How to fix:
Use parameterized queries instead of concatenating user input into SQL.

Safer example:
cursor.execute(
    "SELECT * FROM users WHERE id = ?",
    (user_id,)
)
""",

    "Weak Cryptography": """
Vulnerability:
The code uses a weak hashing algorithm such as MD5 or SHA-1.

Why it is dangerous:
These algorithms are no longer considered suitable for many security-sensitive
cryptographic applications because attacks against them are practical.

How to fix:
Use a modern cryptographic algorithm appropriate for the use case.

Safer example:
import hashlib
hashlib.sha256(data).hexdigest()
""",

    "Unsafe Deserialization": """
Vulnerability:
The application uses pickle deserialization on potentially untrusted data.

Why it is dangerous:
Python pickle data can execute arbitrary code during deserialization. Loading
untrusted pickle files can therefore lead to remote code execution.

How to fix:
Do not deserialize untrusted pickle data. Prefer safer formats such as JSON.

Safer example:
import json
data = json.loads(user_input)
""",
}


def get_fallback_explanation(finding):
    issue_type = finding.get("type", "")

    if issue_type in FALLBACK_EXPLANATIONS:
        return FALLBACK_EXPLANATIONS[issue_type].strip()

    return f"""
Vulnerability:
{finding.get("message", "A potential security issue was detected.")}

Why it is dangerous:
This pattern may introduce a security risk depending on how the code is used
and whether attacker-controlled input can reach it.

How to fix:
{finding.get("recommendation", "Review the code and validate all external input.")}

Safer code:
Follow secure coding practices appropriate for this vulnerability.
""".strip()


def explain_finding(finding):
    prompt = f"""
You are a senior application security engineer.

Explain this security finding clearly for a developer.

Finding:
{finding}

Return:
1. Vulnerability
2. Why it is dangerous
3. How to fix it
4. Safer code example
"""

    if client:
        try:
            response = client.responses.create(
                model="gpt-5-mini",
                input=prompt
            )

            return {
                "success": True,
                "explanation": response.output_text,
                "source": "openai"
            }

        except RateLimitError:
            pass

        except Exception:
            pass

    return {
        "success": True,
        "explanation": get_fallback_explanation(finding),
        "source": "fallback"
    }
 HEAD

# Cloud IAM Policy Risk Checker

## Project Overview
Cloud IAM Policy Risk Checker is a Python-based security tool that analyzes AWS IAM policy JSON and identifies selected security risks, such as excessive permissions, wildcard actions, sensitive IAM permissions, and broad resource access.

## Features
- Analyze AWS IAM policy JSON.
- Detect wildcard permissions such as `Action: "*"`.
- Identify selected sensitive IAM permissions.
- Flag broad resource access.
- Provide security recommendations.
- Calculate a custom risk score from 0 to 100.
- Download a security analysis report.
- Display results through a Streamlit web interface.

## Technologies Used
- Python
- Streamlit
- JSON
- Git and GitHub

## How to Run the Project

1. Install Python.
2. Open the project folder in a terminal.
3. Install Streamlit:

   ```bash
   py -m pip install streamlit
   ```

4. Run the application:

   ```bash
   py -m streamlit run app.py
   ```

5. Open the local URL displayed in the terminal, usually `http://localhost:8501`.

## Project Files
- `app.py` — Web interface built with Streamlit.
- `iam_checker.py` — IAM policy analysis logic.
- `README.md` — Project documentation.

## Limitations
This is an educational prototype that checks selected IAM policy risk patterns. Its risk score is custom, not an official AWS rating. It does not perform complete AWS IAM policy validation or guarantee that a policy is secure.

## Future Improvements
- Add more IAM security rules.
- Improve policy validation and automated testing.
- Add support for additional AWS security checks.
- Explore AWS integration in a future version.

## Author
Cybersecurity Student



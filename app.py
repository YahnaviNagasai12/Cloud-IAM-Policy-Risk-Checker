
import streamlit as st
from iam_checker import analyze_policy

st.set_page_config(
    page_title="Cloud IAM Policy Risk Checker",
    page_icon="🔐",
    layout="centered"
)

st.title("🔐 Cloud IAM Policy Risk Checker")

st.write(
    "Analyze AWS IAM policies and identify selected security risks."
)

st.warning(
    "Prototype only: this tool checks selected risk patterns "
    "and does not replace a complete security review."
)

sample_policy = '''{
    "Version": "2012-10-17",
    "Statement": {
        "Effect": "Allow",
        "Action": "*",
        "Resource": "*"
    }
}'''

policy_text = st.text_area(
    "Paste your IAM Policy JSON here:",
    value=sample_policy,
    height=250
)

if st.button("Analyze Policy", type="primary"):
    risks, recommendations, risk_score = analyze_policy(policy_text)

    if risks[0].startswith("Invalid"):
        st.error(risks[0])
    else:
        st.subheader("Risk Summary")

        st.metric(
            label="Risk Score",
            value=f"{risk_score}/100"
        )

        if risk_score >= 60:
            st.error("High Risk")
        elif risk_score >= 20:
            st.warning("Medium Risk")
        else:
            st.success("Low Detected Risk")

        st.progress(risk_score / 100)

        st.subheader("Security Risks")

        for risk in risks:
            if risk.startswith("HIGH RISK"):
                st.error(risk)
            elif risk.startswith("MEDIUM RISK"):
                st.warning(risk)
            else:
                st.info(risk)

        st.subheader("Recommendations")

        if recommendations:
            for recommendation in recommendations:
                st.write("- " + recommendation)
        else:
            st.write("No recommendations generated.")


                   # Create a downloadable security report
        report = "CLOUD IAM POLICY SECURITY REPORT\n"
        report += "=" * 35 + "\n\n"
        report += f"Risk Score: {risk_score}/100\n\n"

        report += "SECURITY RISKS:\n"
        for risk in risks:
            report += "- " + risk + "\n"

        report += "\nRECOMMENDATIONS:\n"
        if recommendations:
            for recommendation in recommendations:
                report += "- " + recommendation + "\n"
        else:
            report += "No recommendations generated.\n"

        st.download_button(
            label="Download Security Report",
            data=report,
            file_name="iam_security_report.txt",
            mime="text/plain"
        )
         
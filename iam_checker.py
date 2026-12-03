
import json


SENSITIVE_IAM_ACTIONS = {
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachGroupPolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
    "iam:PutGroupPolicy",
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:CreatePolicy",
    "iam:PassRole"
}


def analyze_policy(policy_text):
    try:
        policy = json.loads(policy_text)
    except (json.JSONDecodeError, TypeError):
        return (
            ["Invalid JSON: Please enter a valid IAM policy."],
            ["Correct the JSON syntax and try again."],
            0
        )

    if not isinstance(policy, dict):
        return (
            ["Invalid policy: The top-level JSON value must be an object."],
            ["Provide a valid IAM policy object."],
            0
        )

    risks = []
    recommendations = []
    risk_score = 0

    # Check the policy version
    if "Version" not in policy:
        risks.append(
            "MEDIUM RISK: The policy is missing its Version field."
        )
        recommendations.append(
            "Add the appropriate IAM policy language version."
        )

    # Check the Statement field
    statements = policy.get("Statement")

    if isinstance(statements, dict):
        statements = [statements]

    if not isinstance(statements, list) or not statements:
        return (
            ["Invalid policy: Statement must be a non-empty object or list."],
            ["Provide at least one valid policy statement."],
            0
        )

    for index, statement in enumerate(statements, start=1):
        if not isinstance(statement, dict):
            risks.append(
                f"INVALID POLICY: Statement {index} is not an object."
            )
            recommendations.append(
                f"Correct statement {index} so it is a JSON object."
            )
            continue

        effect = statement.get("Effect")
        actions = statement.get("Action", [])
        not_actions = statement.get("NotAction")
        resources = statement.get("Resource", [])
        conditions = statement.get("Condition")

        if effect not in ("Allow", "Deny"):
            risks.append(
                f"INVALID POLICY: Statement {index} has an invalid or missing Effect."
            )
            recommendations.append(
                f"Set Effect in statement {index} to Allow or Deny."
            )
            continue

        # Normalize Action values
        if isinstance(actions, str):
            actions = [actions]

        if not isinstance(actions, list):
            actions = []

        if isinstance(resources, str):
            resources = [resources]

        if not isinstance(resources, list):
            resources = []

        # Evaluate only Allow statements for these privilege risks
        if effect == "Allow":

            if "*" in actions:
                risks.append(
                    f"HIGH RISK: Statement {index} allows all actions."
                )
                recommendations.append(
                    "Replace Action '*' with only the specific required actions."
                )

            # Detect service-wide wildcards such as s3:*
            for action in actions:
                if isinstance(action, str) and action.endswith(":*"):
                    risks.append(
                        f"HIGH RISK: Statement {index} allows all actions "
                        f"for service pattern {action}."
                    )
                    recommendations.append(
                        f"Replace {action} with the specific service actions required."
                    )

            # Detect selected sensitive IAM actions
            for action in actions:
                if (
                    isinstance(action, str)
                    and action in SENSITIVE_IAM_ACTIONS
                ):
                    risks.append(
                        f"HIGH RISK: Sensitive IAM permission detected: {action}."
                    )
                    recommendations.append(
                        f"Review the need for {action} and restrict it to authorized principals."
                    )

            # Detect broad resource access
            if "*" in resources:
                risks.append(
                    f"MEDIUM RISK: Statement {index} uses Resource '*'."
                )
                recommendations.append(
                    "Restrict resources to specific ARNs wherever the action supports it."
                )

            # Detect missing condition restrictions for sensitive IAM actions
            has_sensitive_action = any(
                isinstance(action, str)
                and action in SENSITIVE_IAM_ACTIONS
                for action in actions
            )

            if has_sensitive_action and not conditions:
                risks.append(
                    f"MEDIUM RISK: Statement {index} grants a sensitive IAM action without a Condition."
                )
                recommendations.append(
                    "Review whether suitable conditions can further restrict this permission."
                )

            # NotAction can grant broad permissions depending on Resource
            if not_actions is not None:
                risks.append(
                    f"REVIEW REQUIRED: Statement {index} uses NotAction with Allow."
                )
                recommendations.append(
                    "Carefully review NotAction, Effect, and Resource together to avoid unintended access."
                )

    # Remove duplicate findings
    risks = list(dict.fromkeys(risks))
    recommendations = list(dict.fromkeys(recommendations))

    # Custom demonstration score, not an official AWS rating
    for risk in risks:
        if risk.startswith("HIGH RISK"):
            risk_score += 40
        elif risk.startswith("MEDIUM RISK"):
            risk_score += 20
        elif risk.startswith("INVALID POLICY"):
            risk_score += 30
        elif risk.startswith("REVIEW REQUIRED"):
            risk_score += 15

    risk_score = min(risk_score, 100)

    if not risks:
        risks.append(
            "No risks detected by the current checks. "
            "This does not guarantee the policy is secure."
        )

    return risks, recommendations, risk_score


if __name__ == "__main__":
    sample_policy = """
    {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*"
        }
    }
    """

    risks, recommendations, risk_score = analyze_policy(sample_policy)

    print("=" * 45)
    print("CLOUD IAM POLICY RISK CHECKER")
    print("=" * 45)

    print("\\nSECURITY RISKS:")
    for risk in risks:
        print("-", risk)

    print("\\nRECOMMENDATIONS:")
    for recommendation in recommendations:
        print("-", recommendation)

    print(f"\\nRISK SCORE: {risk_score}/100")
    print("\\nAnalysis completed.")


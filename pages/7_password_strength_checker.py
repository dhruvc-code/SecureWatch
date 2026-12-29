import streamlit as st
import re

st.set_page_config(
    page_title="Password Strength Checker",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 Password Strength Checker")
st.caption("SecureWatch | Password Security Utility")

st.info(
    "Use sample passwords only. Never enter your real password here."
)

password = st.text_input(
    "Enter a sample password",
    type="password",
    placeholder="Enter test password..."
)

if password:
    score = 0
    checks = {
        "At least 8 characters": len(password) >= 8,
        "Contains uppercase letters": bool(re.search(r"[A-Z]", password)),
        "Contains lowercase letters": bool(re.search(r"[a-z]", password)),
        "Contains numbers": bool(re.search(r"[0-9]", password)),
        "Contains special characters": bool(
            re.search(r"[^A-Za-z0-9]", password)
        )
    }

    score = sum(checks.values())

    st.subheader("Security Analysis")

    for label, passed in checks.items():
        if passed:
            st.success("✓ " + label)
        else:
            st.warning("✗ " + label)

    st.progress(score / 5)

    if score <= 2:
        st.error("Strength: Weak")
    elif score <= 4:
        st.warning("Strength: Moderate")
    else:
        st.success("Strength: Strong")

    st.caption(
        "This is a basic educational checker, not a guarantee "
        "of password security."
    )
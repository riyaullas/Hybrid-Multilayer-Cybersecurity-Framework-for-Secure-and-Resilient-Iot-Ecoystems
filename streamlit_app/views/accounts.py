"""User Accounts (administrators only): create analyst or administrator accounts while public sign-up is closed."""
import streamlit as st

import api
import ui


def render() -> None:
    ui.page_header('User Accounts', 'Create accounts for teammates and examiners. Public sign-up is disabled on the hosted demo.')
    if not ui.is_admin():
        st.info('Only administrators can create accounts.')
        return
    ui.note('The backend stores only a salted PBKDF2 hash of each password. Share new passwords privately (not by e-mail in plain text '
            'where avoidable), and give the <b>analyst</b> role unless the person must register devices or change settings.')
    with st.form('create_user', clear_on_submit=True):
        c1, c2 = st.columns(2)
        username = c1.text_input('Username', max_chars=80)
        role = c2.selectbox('Role', ['analyst', 'administrator'])
        password = c1.text_input('Initial password (10–128 characters)', type='password', max_chars=128)
        confirm = c2.text_input('Confirm password', type='password', max_chars=128)
        submitted = st.form_submit_button('Create account', type='primary')
    if submitted:
        if len(username.strip()) < 3:
            st.error('Username must be at least 3 characters.')
        elif len(password) < 10:
            st.error('Password must be at least 10 characters.')
        elif password != confirm:
            st.error('Passwords do not match.')
        else:
            created = ui.call(api.post, '/auth/register', json={'username': username.strip(), 'password': password, 'role': role})
            if created:
                st.success(f"Created {created['role']} account '{created['username']}'. The action is recorded in the audit trail.")

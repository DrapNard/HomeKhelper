# Samba account management

`shares.core` manages Samba passdb logins for existing local Unix users. It never creates,
disables, or deletes an operating-system account, home directory, or user data. The privileged
helper accepts only validated account names and fixed Samba operations; passwords are supplied
to `smbpasswd` through standard input and are never placed in process arguments or logs.

## Provisioning

1. Confirm the local Unix user already exists on the server.
2. Store that user's Samba password in SecretStore as the `homekhelper` daemon account:

   ```bash
   sudo -u homekhelper homectl secret put shares.samba family-password \
     --state-path /var/lib/homekhelper/homekhelper.db < /secure/path/family-password
   ```

3. In **Server settings → Shares**, save a Samba account plan with the local username and the
   SecretStore key (`family-password` in this example), then select **Apply password**.
4. Add the username to **Allowed Samba users** on each SMB share that should grant it access.

The browser displays account names and whether a SecretStore reference is configured. It never
reads or displays password values. Updating a SecretStore value and applying the password rotates
the Samba credential.

## Removal and protection

**Remove Samba login** requires an explicit confirmation and is refused while any configured SMB
share still lists the account under `allowed_users`. It removes only the Samba passdb record, then
removes the account plan. The SecretStore key is removed only when no other configured account
plan references it. The local Unix user and files remain. The helper treats an already-absent
Samba passdb record as removed so interrupted cleanup can be retried safely. It does not expose
arbitrary `pdbedit`, `smbpasswd`, or shell commands.

Share edits preserve the allowed Samba user list. NFS and WebDAV definitions cannot carry Samba
account restrictions.

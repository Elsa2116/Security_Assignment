CREATE TABLE IF NOT EXISTS app.admin_invitations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text NOT NULL,
  token_hash text NOT NULL UNIQUE,
  invited_by text NOT NULL,
  organization_id uuid NOT NULL REFERENCES app.organizations(id),
  department_id uuid NOT NULL REFERENCES app.departments(id),
  role_code text NOT NULL DEFAULT 'ADMIN' CHECK (role_code='ADMIN'),
  user_id text,
  expires_at timestamptz NOT NULL,
  accepted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS admin_invitations_email_idx ON app.admin_invitations(lower(email),expires_at);

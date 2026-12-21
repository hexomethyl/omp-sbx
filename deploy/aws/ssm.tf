# Both session documents stream their transcripts to /omp-sbx/sessions.
locals {
  session_logging = {
    s3BucketName                = ""
    s3KeyPrefix                 = ""
    s3EncryptionEnabled         = false
    cloudWatchLogGroupName      = aws_cloudwatch_log_group.sessions.name
    cloudWatchEncryptionEnabled = false
    cloudWatchStreamingEnabled  = true
    kmsKeyId                    = ""
  }
}

# Operator sessions run as "omp" and attach to a tmux server owned by omp's
# systemd user manager (linger), so runs survive disconnects, the idle timeout
# and SSM agent restarts, and shells are not no_new_privs (sudo works).
# Run As sets HOME=/home/<user> regardless of passwd, so take it from passwd.
resource "aws_ssm_document" "operator" {
  name            = "omp-sbx-operator"
  document_type   = "Session"
  document_format = "JSON"

  content = jsonencode({
    schemaVersion = "1.0"
    description   = "omp-sbx operator session (runs as omp, attaches to tmux)"
    sessionType   = "Standard_Stream"
    inputs = merge(local.session_logging, {
      runAsEnabled       = true
      runAsDefaultUser   = "omp"
      idleSessionTimeout = "60"
      maxSessionDuration = "1440"
      shellProfile = {
        windows = ""
        linux   = "export HOME=\"$(getent passwd \"$(id -un)\" | cut -d: -f6)\" XDG_RUNTIME_DIR=/run/user/$(id -u); cd \"$HOME\" && systemctl --user start omp-tmux.service && exec tmux attach-session -t omp"
      }
    })
  })
}

# Admin sessions run as ssm-user, which the SSM agent creates with passwordless
# sudo when Run As is off. Only the operator policy guards this document.
resource "aws_ssm_document" "admin" {
  name            = "omp-sbx-admin"
  document_type   = "Session"
  document_format = "JSON"

  content = jsonencode({
    schemaVersion = "1.0"
    description   = "omp-sbx admin session (ssm-user, passwordless sudo; logged)"
    sessionType   = "Standard_Stream"
    inputs = merge(local.session_logging, {
      runAsEnabled       = false
      runAsDefaultUser   = ""
      idleSessionTimeout = "20"
      maxSessionDuration = "240"
      shellProfile = {
        windows = ""
        linux   = ""
      }
    })
  })
}

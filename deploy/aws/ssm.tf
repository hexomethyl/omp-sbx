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
    inputs = {
      s3BucketName                = ""
      s3KeyPrefix                 = ""
      s3EncryptionEnabled         = false
      cloudWatchLogGroupName      = ""
      cloudWatchEncryptionEnabled = false
      cloudWatchStreamingEnabled  = false
      kmsKeyId                    = ""
      runAsEnabled                = true
      runAsDefaultUser            = "omp"
      idleSessionTimeout          = "60"
      maxSessionDuration          = "1440"
      shellProfile = {
        windows = ""
        linux   = "export HOME=\"$(getent passwd \"$(id -un)\" | cut -d: -f6)\" XDG_RUNTIME_DIR=/run/user/$(id -u); cd \"$HOME\" && systemctl --user start omp-tmux.service && exec tmux attach-session -t omp"
      }
    }
  })
}

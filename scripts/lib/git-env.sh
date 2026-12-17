# shellcheck shell=bash
# Helpers for scripts that run git, or tools that run git, in a folder other than this repository.

# clear_git_repo_env unsets the variables that "git rev-parse --local-env-vars" lists, such as
# GIT_DIR and GIT_WORK_TREE. A git hook sets them, and they make a git command in a
# temporary folder act on the hook's repository. It keeps GIT_CONFIG, GIT_CONFIG_PARAMETERS and GIT_CONFIG_COUNT,
# and every other GIT_* variable, such as GIT_CONFIG_KEY_0 or GIT_ASKPASS, because they carry
# configuration and credentials.
clear_git_repo_env() {
  local name names
  # env -i runs git without the caller's GIT_DIR, so a GIT_DIR that names a missing folder cannot fail it.
  names="$(env -i PATH="$PATH" git rev-parse --local-env-vars)" || return 1
  for name in $names; do
    case "$name" in
      GIT_CONFIG | GIT_CONFIG_PARAMETERS | GIT_CONFIG_COUNT) ;;
      *) unset "$name" ;;
    esac
  done
}

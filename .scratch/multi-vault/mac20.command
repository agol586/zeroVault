#!/bin/zsh -f
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd "${0:A:h}"
[[ "$(id -un)" == zvtest1 && "$HOME" == /Users/zvtest1 ]] || { echo "请在隔离的 zvtest1 用户中打开。"; exit 1; }
app="$HOME/Applications/ZeroVault Dev.app"
case "${0:t}" in
  1-Start.command)
    python3 -IB check-mv19.py ZeroVault-MV19-1901-macOS-dev.zip
    if [[ ! -e "$app" ]]; then
      mkdir -p "$HOME/Applications"
      ditto -x -k ZeroVault-MV19-1901-macOS-dev.zip "$HOME/Applications"
    fi
    python3 -IB mac20.py "$app"
    open "$app"
    open -t "使用说明.txt"
    ;;
  2-CLI-MCP.command)
    python3 -IB mac20.py "$app" --live
    ;;
  3-Git-A.command|4-Git-B.command)
    label="${0:t:r}"
    python3 -IB terminal20.py "${label[-1]}"
    ;;
  *) exit 2 ;;
esac
echo "本步通过。请继续按使用说明核对。"

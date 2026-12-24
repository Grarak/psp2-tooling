# What session.sh and retail_vita.sh use from a Linux host, on macOS. Sourced only there.
#
#   lsusb -d VID:PID    macos/bin/lsusb, from the I/O registry
#   stat -c %s, date +%3N, tail --pid=PID    functions over the BSD tools
#   V4L2 and ALSA capture    macos_grab and macos_audio, ffmpeg's AVFoundation input
#   Bash 4 syntax    macos_bash5 starts the script again under Homebrew's bash (macOS has 3.2)
PATH=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/bin:$PATH
export PATH

if ! command -v timeout > /dev/null; then
    command -v gtimeout > /dev/null || { echo "timeout is missing: brew install coreutils" >&2; exit 1; }
    timeout() { gtimeout "$@"; }
fi

macos_bash5() {
    [ "${BASH_VERSINFO[0]}" -ge 5 ] && return
    local shell
    for shell in "${BASH5:-}" /opt/homebrew/bin/bash /usr/local/bin/bash; do
        [ -x "$shell" ] && "$shell" -c '[ "${BASH_VERSINFO[0]}" -ge 5 ]' && exec "$shell" "$0" "$@"
    done
    echo "bash 5 is missing: brew install bash (or BASH5=PATH)" >&2
    exit 1
}

stat() {
    if [ "$1" = -c ] && [ "$2" = %s ]; then shift 2; command stat -f %z "$@"; else command stat "$@"; fi
}

date() {
    case "$*" in
    +*%3N*)
        local now=$EPOCHREALTIME format=${1#+}
        local fraction=${now#*[.,]}
        printf "%(${format//%3N/${fraction:0:3}})T\n" "${now%[.,]*}" ;;
    *) command date "$@" ;;
    esac
}

tail() {
    case "${1:-}" in
    --pid=*)
        local owner=${1#--pid=} reader
        shift
        command tail "$@" &
        reader=$!
        while kill -0 "$owner" 2> /dev/null && kill -0 "$reader" 2> /dev/null; do sleep 1; done
        kill "$reader" 2> /dev/null ;;
    *) command tail "$@" ;;
    esac
}

# The capture card by its AVFoundation names (ffmpeg -f avfoundation -list_devices true -i ""), not
# by index: indices change. The app that runs this needs macOS's camera and microphone permissions.
macos_grab() { # macos_grab OUT.png: the 11th frame, as on Linux
    ffmpeg -nostdin -v error -f avfoundation -framerate "${CAPFPS:-60}" -video_size "${CAPSIZE:-1280x720}" \
        -i "${CAPDEV:-USB Video}:none" -vf 'select=gte(n\,10)' -frames:v 1 -y "$1"
}
macos_audio() { # macos_audio SECONDS OUT.wav
    ffmpeg -nostdin -v error -f avfoundation -i ":${AUDDEV:-USB Digital Audio}" -t "$1" \
        -c:a pcm_s16le -ar 48000 -ac 2 -y "$2"
}

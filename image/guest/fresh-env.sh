# shellcheck shell=bash
# Sourced by prepare-site.sh. Site-only root-owned engine environment files. The
# release template contains markers, never secret values. Do not source the env,
# export it or pass its contents to any external program in command arguments.
: "${inputs:?site input directory required}" "${bundle:?release directory required}" "${initialized:?site lifecycle required}"

install_site_file() {
    local path=$1 owner=$2
    [[ ! -L $path ]] || die "unexpected symlink: $path"
    if [[ ! -e $path ]]; then
        tmp=$(mktemp -- "${path%/*}/.init.XXXXXXXX")
        tee "$tmp" >/dev/null
        chmod 0400 "$tmp"
        chown "$owner" "$tmp"
        ln -T -- "$tmp" "$path"
        rm -f -- "$tmp"
        tmp=
    fi
    [[ -f $path ]] || die "invalid site file: $path"
    chmod 0400 "$path"
    chown "$owner" "$path"
}
install_input() { install_site_file "$inputs/$1" "$2"; }

prepare_fresh_env() {
    local file=$1 path=$inputs/$1 template=$bundle/site-templates/$1 text value marker='{{P0_NEW_HEX32}}'
    [[ -f $template && ! -L $template ]] || die "missing fresh environment template: $file"
    if [[ -e $path || -L $path ]]; then
        [[ -f $path && ! -L $path && -s $path ]] || die "invalid existing environment: $file"
        install_input "$file" 0:0 </dev/null
        return
    fi
    [[ $initialized == no ]] || die "missing existing site credential file: $file"
    text=$(<"$template")
    [[ $text == *"$marker"* ]] || die "template lacks credential slots: $file"
    while [[ $text == *"$marker"* ]]; do
        value=$(od -An -v -tx1 -N32 /dev/urandom | tr -d '[:space:]')
        [[ $value =~ ^[0-9a-f]{64}$ ]] || die 'could not generate site credential'
        text=${text/"$marker"/"$value"}
    done
    install_input "$file" 0:0 <<<"$text"
}

# Bash completion for binweaver-cli.
# Install: source this file, or drop it in /etc/bash_completion.d/.

_binweaver_cli() {
    local cur prev words cword
    _init_completion || return

    local subcommands="inspect fields extract compare hash entropy locate map find strings icon match scan diagnostics --version --help"

    if [[ $cword -eq 1 ]]; then
        COMPREPLY=($(compgen -W "$subcommands" -- "$cur"))
        return
    fi

    local sub=${words[1]}
    case "$sub" in
    inspect)
        case "$prev" in
        --no-mmap | --json | --html) ;;
        *) COMPREPLY=($(compgen -W "--json --html --no-mmap" -- "$cur")) ;;
        esac
        ;;
    extract)
        if [[ $cword -eq 3 ]]; then
            COMPREPLY=($(compgen -W "section: segment: resource: overlay range:" -- "$cur"))
        fi
        ;;
    scan)
        COMPREPLY=($(compgen -W "--recursive --csv --jobs" -- "$cur"))
        ;;
    strings)
        COMPREPLY=($(compgen -W "--min --ascii --utf16 --max" -- "$cur"))
        ;;
    find)
        COMPREPLY=($(compgen -W "--text --max" -- "$cur"))
        ;;
    match)
        COMPREPLY=($(compgen -W "--recursive" -- "$cur"))
        ;;
    compare)
        COMPREPLY=($(compgen -W "--json --all" -- "$cur"))
        ;;
    entropy)
        COMPREPLY=($(compgen -W "--window" -- "$cur"))
        ;;
    icon)
        COMPREPLY=($(compgen -W "--index" -- "$cur"))
        ;;
    *)
        # file-path arguments for everything else; let readline's default
        # filename completion take over.
        _filedir
        ;;
    esac
}

complete -F _binweaver_cli binweaver-cli

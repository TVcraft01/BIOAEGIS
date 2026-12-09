# Interactive shell settings for a normal desktop account.
export EDITOR=nano
export PAGER=less
export HISTSIZE=5000

alias ll='ls -alF'
alias gs='git status'
alias gd='git diff'

PS1='\u@\h:\w\$ '

if [ -d "$HOME/.local/bin" ]; then
    export PATH="$HOME/.local/bin:$PATH"
fi

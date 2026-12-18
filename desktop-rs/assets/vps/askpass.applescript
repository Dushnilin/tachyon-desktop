#!/usr/bin/osascript
-- OpenSSH reads stdout directly; no password in argv, shell, clipboard or Rust state.
on run argv
    set question to item 1 of argv
    set ru to (system attribute "TACHYON_VPS_LANG") is "ru"
    set heading to "Tachyon · SSH"
    if question contains "fingerprint" and question contains "continue connecting" then
        set hintText to "Verify this fingerprint in the provider console before trusting the host."
        if ru then set hintText to "Сверьте отпечаток ключа с консолью провайдера перед подключением."
        display dialog (hintText & return & return & question) with title heading buttons {"Cancel", "Trust"} default button 1 cancel button 1 with icon caution
        return "yes"
    end if
    if question contains "password:" or question starts with "Enter passphrase for key" then
        set answer to display dialog question default answer "" with hidden answer with title heading
        return text returned of answer
    end if
    error number -128
end run

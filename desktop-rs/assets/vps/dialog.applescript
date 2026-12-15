on run argv
    set heading to item 1 of argv
    set promptText to item 2 of argv
    set choices to items 3 thru -1 of argv
    if (count of choices) is 1 then
        set answer to display dialog promptText default answer (item 1 of choices) with title heading
        return text returned of answer
    end if
    set answer to choose from list choices with title heading with prompt promptText
    if answer is false then error number -128
    return item 1 of answer
end run

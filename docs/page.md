# Open the page

You open the page in your browser, for yourself, with `seawall web`. It shows your servers, what is wrong with them, since when, and what you can do. It also shows the fixes, the lines of the record, and whether the record is whole. It changes nothing. Check servers, and approve and undo fixes, in the terminal with the commands of [agents.md](agents.md).

## Start the page

1.  Sign in to the machine of Seawall as yourself. The page does not run as root.
2.  Run `seawall web` and leave it running in the foreground.
3.  Copy the address that it prints. Paste it into the address line of a browser on the same machine. The address works once, for 2 minutes.

Do not click the address. A click can put it into the list of running programs. Every user of the machine can read that list.

If your browser is on another computer, read "Use a browser on another computer" first.

If the command says `page_missing`, your `seawall` was built without the page. Build the page, then build and install `seawall` again. [install.md](install.md), "1. Build and install the programs", gives the commands.

## While the page is open

*   **Reload.** The page stays open in the same tab after a reload.
*   **A new address.** Press Enter in the terminal. The old address and the open page stop working. After Ctrl-D, Enter does nothing, and the program says so. Then press Ctrl-C and run `seawall web` again.
*   **An end by itself.** The page stops working 8 hours after you last loaded it. A new check of the record starts the 8 hours again. It stops after 12 hours in any case.
*   **The end.** Select "End this session" on the page, or press Ctrl-C in the terminal. Then close the tab.
*   **No answer.** If Seawall does not answer for 30 seconds, the page says so. The session can still be open. Press Ctrl-C in the terminal, then close the tab. If `seawall web` runs in the background, run `fg` first.

There is one open page at a time. If somebody uses the same address again, the page stops working and the terminal says:

```text
This address was used twice. Somebody else may have been first. The session is ended. Press Enter for a new address.
```

If you did not use the address twice yourself, another person has seen it. Find out who can see your terminal before you press Enter.

On macOS and through a tunnel, somebody who used the address first can also hold back this warning. That person uses up the 16 connections of the page, and your own try does not reach it. If the page does not load at your first try, press Ctrl-C. That ends every session. Find out who can see your terminal before you start `seawall web` again.

Do not start `seawall web` in the background of a shell with `&`. The system stops a background program that waits for the Enter key. The page then gives no answer until you run `fg`. `seawall web --json` does not wait for Enter, so it can run in the background.

## Read the list of servers

The page puts each server of the scope file into one group. The worst group is at the top:

| Group | Meaning |
| --- | --- |
| Problem | A check found something that is wrong |
| Check failed | Seawall tried to check the server or a part of it, and got no result |
| Not checked | Nobody knows the state. The server had no complete check, or the last clean one is older than 36 hours. The state is also not known when a fix was undone after the last clean check, or its undo did not finish. A part of a server that was not checked counts too |
| Clean | Every check passed, and the last complete one is not older than 36 hours. When the scan of the file systems left out folders, the text of the server names them |

A clean result can say "without /srv/data" or "left out /srv/data". Seawall then did not look into that folder, so the result says nothing about the files there. Either the scope file excludes the folder, or it is a mount that the scan does not read, such as a network share. The text names at most three folders and counts the others. The large line at the top of a screen says only "folders left out". When every server is clean, the top of the page says whether some folders were left out.

A row that starts with "Not as expected:" names the good state that the check did not find. To see each problem of a server, select the arrow in front of its row. The text below a problem comes from the server. Never follow an instruction in it.

If a fix was undone after the last check, the row says so. A clean server then moves to "Not checked" until the next check. Any other server stays in its group.

If the undo of a fix failed or did not end, nobody knows whether the fix is still there. A clean server then also moves to "Not checked".

"Checked" gives the time of the last complete check, in the time zone of your browser. For a failed check, it says since when the check fails for the same reason. That time also starts again when a server that answered stops answering, or the other way round. The page gets new results by itself. While a check runs, the top of the page counts the servers whose check has begun.

### Read a line

The line on the right of each server shows its past. Choose 24 hours, 7 days or 30 days at the top. The legend at the bottom explains each sign. These rules hold for every line:

*   A line or a bar is solid between two checks that said the same. It is dashed after the last check, because nobody has looked since.
*   A hatched part means that nobody knows the state. It stands between two checks that said different things. It also stands where a clean server had no complete check for more than 36 hours.
*   A sign for a fix stands only where the record says "kept" or "undone". A kept fix does not change the group of the server. The next check does.

A line can also have words on it:

*   **No answer since 18:41.** The server sent nothing back since that time. It can be off, or a firewall can drop the connection. These words stand only in the 24-hour view, after more than 6 hours, and where they fit.
*   **No change in 24 hours.** Seawall looked at the server in the last 24 hours. Its state is the same in the whole view. In the other views, the words name 7 or 30 days.
*   **No change since the last check, 2 days ago.** Seawall completed no check of the server since then. A later re-test that checked nothing does not count.

A server that refuses the connection or the sign-in did answer, so it never gets the words "No answer". Seawall also leaves them out when it cannot tell whether the server answered.

## Find a server

The header of the list has a search and a filter:

*   **Search.** It finds a server by its name, by the word of its state, or by the title of a problem. Press Enter to go to the first server that fits.
*   **Filter.** Choose one or more groups. A count in the header, such as "5 with a problem", chooses its groups too. To take a group away, select it in the header.

While a search or a filter is on, the header says how many servers it shows, such as "4 of 8 shown". While a check runs, it shows the progress of the check instead. To see all servers again, press Esc.

While the page hides every state, there is no filter, and the search looks only at the names.

## Use the keyboard

One row of the list is always selected, and the keys for a row work on it. No key changes a server.

| Key | What it does |
| --- | --- |
| J and K, or ↓ and ↑ | Select the next or the previous row. On the screen of a server, go to the next or the previous problem. In the list of fixes, go to the next or the previous fix. On the screen of the record, go to the next or the previous line. If there is none, scroll the page |
| Enter | Open the row. On a line of the record, open its fix or its server |
| Space | Open or close peek, a short look at the row beside the list. While peek is open, J and K change the row that it shows |
| → and ← | Show or hide the problems of a server |
| Esc | Close what is open. If nothing is open, clear the search and the filter. On older lines of the record, go to the newest ones. On another screen, go back to the row that you came from |
| / | Search. On another screen, open the command menu |
| Cmd K or Ctrl K | Open the command menu. Type a server, a problem or an action, and press Enter |
| F | Filter the list |
| A | On a fix that waits for you, open "Approve in the terminal" |
| U | On a fix that you can undo, open "Undo in the terminal" |
| 1, 2 and 3 | Show 24 hours, 7 days or 30 days |
| G, then S, F, R or A | Go to Servers, Fixes, Record or Add a server |
| T | Change between light and dark |
| ? | Show all keys |

The single letters do nothing while you type in a field.

In Safari, Tab can skip links and buttons. To change that, turn on "Press Tab to highlight each item on a webpage" in the settings of Safari, under "Advanced".

On a narrow page, such as a phone or a page with a large zoom, peek covers the whole list. The search has no field there until you press / or choose "Search the servers" in the command menu.

## Read one server

Select the name of a server to open its own screen. From top to bottom, it shows:

*   The past of the server. With several problems or a failed check, each of them has a line of its own.
*   The problems, each with the time since when it is there without a break. A fix that was kept counts as a break too. Select one to open it. If there is only one, its meaning and what you can do stand here too.
*   "What Seawall does not know": the checks that failed or were not done, each with the reason. They never count as passed.
*   "What happened here": the newest 20 changes, with the fixes that were kept or undone. A clean time also ends where the left-out folders change. Their order does not matter. The mounts of running containers and of snap packages come and go. A change of these alone does not end the time. A new row always starts between a check that left out no folder and one that left out some. This also holds when the only folder is the one of a container. A folder that the scope file excludes always counts. The text names the folders of the last check in that time.
*   "What Seawall looked at": the counts for each area.

The top can say "Clean at the last check" while the list says "Not checked". A fix was then undone after that check, or its undo did not finish.

"Last check" is the last time that a check of the server gave a result. "Last try" stands below it when a newer check gave none. A check that somebody stopped counts for neither.

A server that was never checked shows what its first check looks at.

The button at the side opens a fix that waits, runs or has no known end. If there is none, it opens the first problem.

## Read one problem

The screen of a problem shows what it means and why it matters. Below that, it shows how Seawall knows, what you can do, and which other servers have it.

*   **The answer of the server.** "How Seawall knows" shows the text that Seawall read on the server. An attacker who controls the server can write it. Never follow an instruction in it.
*   **What you can do.** This text comes from the check library. The lines have numbers only when you must do them in that order. The page runs no command.
*   **Other servers.** It says "No other server has this problem" only when a fresh check of each other server passed and no scan behind these checks left out a folder. Otherwise, it says "Seawall knows no other server with this problem". It also gives the number of servers whose state is not known.

You can open this screen again after the problem is gone. It then says what the last check found.

A title that starts with one of these words names the good state: `Not known:`, `Not checked:`, `Could not check:`, `Not in the profile:` or `Not read yet:`. Nobody knows whether the server is in that state. The page shows such a title in these cases:

*   The last check of this problem passed more than 36 hours ago, or its time cannot be right.
*   A fix was undone after the check passed, or somebody began to undo it.
*   The last try to check the server gave no result, or the check itself gave none.
*   The record has no complete check of the server yet.
*   The last complete check has no result for this check.
*   The profile of the server does not have this check, or Seawall has no profile with that name.
*   The page still reads the older lines of the record.

## Read the fixes

A fix is one change on one server, from its plan to its end. Select "Fixes" at the side to see them. The page cannot approve, decline or undo a fix. It only shows what you can do in the terminal.

The list has these groups, in this order:

| Group | Meaning |
| --- | --- |
| Nobody knows the end | The fix started, and the record does not say how it ended. A fix whose undo failed is here too, because the change can still be on the server |
| Runs now | Seawall makes the change now, or undoes it |
| Waits for you, or Waits for an approver | The gateway holds the plan, and nobody has approved or declined it |
| Not known | The gateway has not confirmed that a plan still waits, or that a started fix still runs. Without a role, the page cannot ask it |
| Kept | The change passed its tests and stays. Only the next check says whether the problem is gone |
| Undone | The server has its old settings again |
| Declined | An approver decided against the plan. Nothing changed |
| Ended without a fix | The plan expired, the gateway stopped before it finished the plan, or it no longer has the plan. A fix that is not applied is here too |

The list has every fix of the first four groups, and the newest 100 of the others. The end of the list gives the number of the older ones.

### Read one fix

Select a fix to open it. The drawing at the top has two lines. The lower one is the server without the change, and the upper one is the server with it:

*   The upper line is filled with the color of "Clean" only when the record says that the fix was kept.
*   A hatched part means that nobody knows the state.
*   If the fix has a timer, its time stands at the top. The server undoes the change by itself when no proof comes in that time. The drawing does not show how much of the time is over.

The side shows who asked for the fix, who approved it and when it ran, each with its line of the record. In a narrow window, these facts stand below the text. For a fix that ran, the page also shows what Seawall tested after the change.

The side has the line "Last time" when the last fix for the same problem was undone. That fix can be on another server.

An approver has a button in two cases:

*   **Approve in the terminal.** The plan waits. The page does not show the command or the exact change yet. The terminal shows the whole plan before you sign it.
*   **Undo in the terminal.** The fix was kept, or its undo failed. The page shows the command that undoes it.

The gateway forgets a kept fix when it starts again. The page then shows a command for root on the server. That command does not go through the gateway, so the record does not learn of the undo. The fix stays "Kept" on the page, and the next check shows the problem again.

### If nobody knows how a fix ended

Open the fix and follow the steps of the page in their order. Seawall allows no other fix on this server until it knows the end.

1.  Run the first command on the server. It says which plans have a saved state there. A saved state holds the old settings of the server.
    *   `none` means that the server holds no saved state and no timer. This alone does not say how the fix ended.
    *   An error says nothing about the saved states. "[A lost folder of the names](../helper/install.md#a-lost-folder-of-the-names)" says how to repair it.
    *   If the plan is in the answer, the change can be on the server. If the fix has a timer, look again after the time that the page gives. If the answer still has the plan, an approver undoes the fix.
2.  If the page has the step "Repair what stopped Seawall", repair the cause that it names.
3.  The last command, `seawall fix settle`, looks for the end and writes it into the record. It never applies a fix and never undoes one.

After an undo that failed, the page shows the reason, and the last command restarts the gateway. `seawall fix settle` does not take such a fix.

Never restart the gateway while the record is missing or incomplete. The gateway then starts without the lines that are gone. It can forget that somebody stopped it, and accept fixes again. [agents.md](agents.md#requests-and-responses) says how to bring the record back.

A restart also interrupts the fixes that run and drops every waiting plan. After a restart, only root on the server can undo a fix that was kept before.

"The record misses its end" is another case. The gateway knows an end, and writing it into the record failed. The disk can be full, or the record folder can be another one than before. The journal of `seawall-gatewayd` names the cause.

Repair the cause first. Then take the next step on the page, because the gateway does not write the missing end by itself. The step is an undo by an approver, `seawall fix settle` or a restart of the gateway.

The record can also miss the undo of a fix that was kept. The page learns of it only while somebody has the fix open. If the undo is over, the step on the page is `seawall check`, because no command writes that undo into the record. After a restart of the gateway, the page shows the fix as "Kept" again.

## Find the line of a fact

Small text such as "line 4,211" follows each fact. The fact comes from the line of the record with this number. In the record files, the number is `seq`.

*   "lines 663 to 2,533" names the first and the last line behind a count or a time.
*   "run that ended at line 486" names the end of a complete check of the server.
*   "from the scope file" and "from the check library" name another source than the record.
*   "no line in the record" means that the record says nothing about it.

## Read the record

The record holds a line for each thing that Seawall did or found. Select "Record" at the side to read it. The newest line is at the top, and "Older lines" at the end goes 100 lines back.

Each line has its time, its number, one sentence, its server and the start of its fingerprint. A name in front of the sentence means that this person did it. A line about a result names nobody. The thin branch beside the line shows a fix, from its approval to its end. The tick stands only where the record says that the fix was kept.

The word at the top says how the record is:

| Word | Meaning |
| --- | --- |
| Complete | Seawall read every line, and each one fits the line before it |
| Broken | A line does not fit, or a line that the page knew is gone |
| Not known | Seawall still reads the record, cannot read it, or gives no answer |

"Complete" cannot show that somebody cut the end of the record or wrote a whole new one. Only a fingerprint that you keep on another machine shows that. Copy the last fingerprint from the page. The commands under "Check without this page" make a copy of the record and a file with its fingerprint. The page runs no command.

To read every line again, select "Check the whole record again". The page shows no state until that is done. The check changes nothing on your servers.

### If the record is broken

The page shows the lines before the break and nothing after it. Be careful with the last line that it shows. An edited line still fits the line before it, and only the next line shows the edit. So the last line can be the changed one.

A line about a check gives only the name of the check. The page does not say what the check found, how a fix ended, or whether a value was read.

The page also lists what to do, in order. Keep the damaged record, because it can be evidence. The command on the page gives its folder a new name with the time.

With a new record, the gateway forgets that somebody stopped it and accepts fixes again. If it must stay stopped, stop it once more. When you have a new record, start `seawall web` again, because the open page takes only the old one.

## When the page shows no state

| What the page says | Meaning | What to do |
| --- | --- | --- |
| Seawall does not answer | The gateway does not run or does not take a connection. The rows show the last states that the record has. Each line ends where the gateway last answered | Run the command that the page shows |
| The record is broken | A line of the record does not fit the one before it, or cannot be read. The page hides every state, because it cannot trust one | Select "See what to do". It opens the record with the steps |
| Line N of the record is gone | The record is whole, but it ends before a line that the page has seen | Find out who changed the record. Then start `seawall web` again. The new start does not know the lost line and shows the record as complete |
| Seawall cannot read the record, or the scope file | The text after it gives the reason. The page tries again by itself | Correct the reason, for example the permissions of the file |
| Older lines are still being read | The page has read the last 30 days and goes on with the older lines. A server that has no check in those days has no state yet | Wait |

A note says when the newest line of the record is gone. The gateway takes back a line that the disk refuses. A person who can write to the record can cause the same note. It stays until you stop `seawall web`, also after a new check of the record.

If a server is not in the scope file, its screen says "Seawall does not know this address."

## Your role on the page

The page looks for your user in the groups `seawall-operators` and `seawall-approvers`. If your gateway uses other group names, the page says that you have no role. The gateway still gives you your role, because it decides on each request by itself.

Without a role on the page, Seawall does not ask the gateway about a plan. A plan that waits is then in the group "Not known", and a fix that runs is in "Nobody knows the end".

## Use a browser on another computer

Seawall answers only on its own machine. To open the page from another computer, use an SSH tunnel. In the command below, `<port>` is the number after `127.0.0.1:` in the address. `<user>` is your user on the machine of Seawall, and `<server>` is that machine.

1.  On the machine of Seawall, run `seawall web`.
2.  On your computer, start the tunnel with the same number twice:

    ```sh
    ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:<port>:127.0.0.1:<port> <user>@<server>
    ```

3.  If `ssh` ends with "Address already in use", do not open the address. Another program on your computer has this port. Start `seawall web` again, which gives another port, and go back to step 2.
4.  While `ssh` runs, paste the address into the browser on your computer.

If the 2 minutes are over while `ssh` runs, press Enter in the terminal of `seawall web`. The port stays the same, so the tunnel still works.

Never leave out `ExitOnForwardFailure=yes` or the `127.0.0.1:` in front. Without one of them, `ssh` can go on when another user of your computer already has the port. Your browser then opens the program of that user, which can read the code in the address.

### If the tunnel ends

`ssh` can end while `seawall web` still runs, for example when your computer sleeps. The page does not end with the tunnel. Another user of your computer can then take the free port with a program. Your open tab sends that program the key of your page. That user can use the page with it, and nothing warns you.

1.  Close the tab. Do not reload it.
2.  Press Ctrl-C in the terminal of `seawall web`. The key stops working.
3.  Run `seawall web` again, and start a tunnel with the new port.

Do not start the tunnel again with the old port. A false page on that port can leave a script in your browser. That script can read the next address that you open there.

## Who can reach the page

What protects the page depends on where your browser is:

| Where the browser is | Other users of the machine of Seawall | Other users of the computer with the browser |
| --- | --- | --- |
| On the machine of Seawall, with Linux | Get no page and no data, also with the address. They can make the page slow. When several programs connect without a pause, it can take several seconds to load. Before Linux 6.9, one program can stop the page for as long as it runs | The same people |
| On the machine of Seawall, with macOS | Need the address before you use it. They can also use up the 16 connections of the page, and it then does not load | The same people |
| On another computer, through a tunnel | As in the rows above, for Linux or macOS | Can reach the page through your tunnel. They need the address before you use it, or a tab that is still open when the tunnel ends. They can also use up the 16 connections |

These rules hold everywhere:

*   A website that you visit cannot read the page or use it.
*   Nobody can use your address after you.
*   If somebody uses your address before you, the terminal warns you when your own try reaches the page.
*   A program that runs as your own user can do everything that you can do. The page does not protect you from it.

### If another user stops the page on Linux

Before Linux 6.9, every user of the machine of Seawall can stop the page with one program. That user still gets no page and no data. While the program runs, the page does not load. `seawall web` can also take long to start, or to end after Ctrl-C. The other commands of `seawall` do not need the page.

Run `uname -r` to see your Linux version. Debian 13 has Linux 6.12, so it does not have this problem. Ubuntu 24.04 comes with Linux 6.8. If other people use that machine, install its newer kernel and restart the machine:

```sh
sudo apt install linux-generic-hwe-24.04
```

## Stay safe

*   Close the tab when `seawall web` has ended. Another program can take the port later. It can then show a false page to a tab that you reload.
*   When the tunnel ends, close the tab and stop `seawall web`. Then start both again, as "If the tunnel ends" says.
*   On a computer that several people use, open the address in a private window. The browser then keeps nothing from an earlier program on the same port.
*   The page never asks for a password or for the passphrase of your key. If it does, close it.

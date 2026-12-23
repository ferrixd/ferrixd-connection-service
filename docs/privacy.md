# Privacy

The service shows its privacy notice at `/privacy`. It says what this program
does with data, and names the `operator` and `contact` of the configuration. This
page is for those who run it.

## What is stored

| Data | Where | Until |
| --- | --- | --- |
| Listing: what the operator wrote, public key, instance ID, time of the last report, results of checking the address | database, the first part public | removal, or 8 days after the last report |
| Removed listing: instance ID and time | database | 15 minutes, against replayed reports |
| Heartbeat: version, plugin ABI, system, ranges, features, instance ID, first and last report | database, only statistics public | 90 days after the last report |
| Blocks: instance ID or host name, reason | database | until lifted |
| IP address of who reports; address of who is checked | memory | a day; an hour |

Nothing connects a heartbeat with a listing: they have different keys, and no
address is stored with either. Statistics are made once an hour and show no group
of fewer than 5, nor one that could be calculated from the others.

The log names instances whose listing was verified, and no IP addresses.

## What is left to you

- **The web server in front** sees every IP address. Say in `privacy_note` what it
  logs and for how long, or turn that off.
- **`privacy_note`** is the place for what depends on you and your country: the
  legal basis, processors such as your hosting provider, the authority to complain
  to. The text that the service shows by itself is not legal advice, and may not be
  enough where you are.
- **Requests** about a listing: `ferrixd-directory list` shows everything there is
  about it, `delete` deletes it, and `block` keeps it from coming back. An operator
  can prove a listing is theirs by changing its description. For heartbeats, only
  the instance ID says which one it is: `heartbeat <instance>` shows it, `delete`
  deletes it.
- **Backups** keep what was deleted.
- **Abuse**: say on your pages or in your own rules what you remove. The pages say
  whether entries are reviewed.

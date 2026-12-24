## Context

`giano_openWalletManagement` takes no parameters and returns nothing (WM-39, WM-40), so an application cannot ask it for one
section. Pending members are already in the management controller's state, with the review as a flow of its own.

## Goals / Non-Goals

**Goals:** one call takes the admin to the member who is waiting; the application learns nothing new.

**Non-Goals:** telling the application that someone is waiting; opening a given invite; cancelling unused invites here.

## Decisions

### D1. A request of its own
A parameter on `giano_openWalletManagement` would break WM-39. A second request with a fixed meaning keeps it, as
`giano_inviteMember` did.

### D2. No invite ID, and nothing back
An application that could name an invite could put one in front of the admin and hide the others. The wallet decides what is
waiting. The answer is empty whatever the admin does, and also when no one is waiting or the tenant has invites off: any
difference would tell the application about the wallet's members.

### D3. Neither a grant nor a session is needed
`giano_inviteMember` needs both, because it returns a link. This request returns nothing, so it follows the management
interface: it opens for any allowed origin, and the screen signs the user in.

### D4. The direct review happens once
The screen opens the only review when the invites are first known. An admin who goes back sees the list with that member, and is
not sent into the review again. After an approval or a decline, the list says what is left.

### D5. A failed read is not an empty list
The controller keeps the last list when a read fails, and an empty one looked the same as "no one". The state now has
`pendingInvitesKnown`. The screen says "No one is waiting for your approval" only when it is true.

### D6. An opt-in option of the host
A wallet with its own UI that does not know the new kind would never answer it. With `pendingMembers` off, the default, the
request fails with `4200` and the application can offer the management interface. It must do so from a new click: the refused
request has used the user gesture, so a popup opened right after it is usually blocked.

### D7. An approved member who was not saved is offered the save
An owner change can confirm on-chain while saving it to wallet-api fails. The invite then still counts as filled. The screen
compares each filled invite's key with the owners. When it is one already, it offers the save, because a second approval would
try to add an owner that exists. Such an invite does not open the direct review.

## Risks / Trade-offs

- **An older wallet does not know the request** → it fails, and the guide says to offer `openWalletManagement()` on a button.
- **An admin does not see their unused invites here** → they stay in Manage, where they can be cancelled.

## Migration Plan

None. The wallet and the packages can be released in any order.

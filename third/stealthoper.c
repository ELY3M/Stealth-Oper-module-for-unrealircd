/*
 * stealthoper - Lets IRC Operators hide themselves completely from
 *               regular (non-oper) users.
 *
 * UnrealIRCd 6 third-party module.
 *
 * While an IRC Operator has the stealth user mode set (default +X, see
 * below), regular users will NOT see that oper:
 *   - JOIN / PART / QUIT / NICK / AWAY / CHGHOST / SETNAME / ACCOUNT are not shown
 *   - not listed in /NAMES, /WHO (also WHOX), /ISON, /USERHOST, /USERIP
 *   - /WHOIS, /MODE nick, /INVITE, /KICK, /PRIVMSG, /NOTICE, /TAGMSG on the
 *     oper's nick act as if the nick does not exist (401 No such nick)
 *   - MONITOR and WATCH do not report the oper as online
 *   - /LIST user counts and the LUSERS operator count do not include the oper
 *   - MODE / KICK / TOPIC done by the hidden oper appear to come from the
 *     server, and the topic / ban "set by" fields don't reveal the oper
 *   - when the mode is set while already in channels, the oper "PARTs" for
 *     regular users; when it is unset, the oper "JOINs" again (with +o etc.)
 * IRC Operators always see hidden opers normally.
 *
 * While hidden, the oper cannot talk in channels (that would reveal them).
 * Private messages FROM the hidden oper TO a user are delivered as usual.
 *
 * WHY NOT +I?  In UnrealIRCd 6, user mode +I is a built-in mode (hide idle
 * time, see set::hide-idle-time), so a module cannot register it. The
 * letter is configurable:
 *
 *   loadmodule "third/stealthoper";
 *   set {
 *       stealth-oper {
 *           usermode "X";   // any unused letter, default X
 *       }
 *   }
 *
 * IMPORTANT: load this module on ALL servers of your network.
 */

/*** <<<MODULE MANAGER START>>>
module
{
	documentation "https://modules.unrealircd.org/";
	troubleshooting "In case of problems, contact the module author.";
	min-unrealircd-version "6.*";
	post-install-text {
		"The module is installed. Add this line to unrealircd.conf on EVERY server:";
		"loadmodule \"third/stealthoper\";";
		"Then /REHASH. IRC Operators can now hide with: /MODE yournick +X";
	}
}
*** <<<MODULE MANAGER END>>>
*/

#include "unrealircd.h"

#define MYCONF               "stealth-oper"
#define DEFAULT_STEALTH_CHAR 'X'

ModuleHeader MOD_HEADER
  = {
	"third/stealthoper",
	"1.0.0",
	"User mode that lets IRC Operators hide completely from regular users",
	"ELY3M",
	"unrealircd-6",
	};

/* Globals */
long UMODE_STEALTH = 0L;
static char pending_char = DEFAULT_STEALTH_CHAR; /* from config test */
static char stealth_char = DEFAULT_STEALTH_CHAR; /* active letter */
static int stealth_bypass = 0;                  /* our own announce sends */

#define IsStealth(x) (UMODE_STEALTH && (x) && IsUser(x) && ((x)->umodes & UMODE_STEALTH))

/* Flags for filter_targets() */
#define TF_ERR_NOSUCHNICK  0x01  /* send 401 for hidden targets */
#define TF_ENDOFWHOIS      0x02  /* also send 318 (WHOIS) */
#define TF_BLOCK_CHANNEL   0x04  /* hidden sender may not send to channels */
#define TF_QUIET           0x08  /* ... and don't tell them about it */

#define MAXPKTPARAMS 32
#define PKTBUFSIZE   16384

typedef struct {
	char *v[MAXPKTPARAMS];
	int n;
	int trailing; /* 1 if last param was a :trailing param */
} PktParams;

/* Forward declarations */
int stealth_config_test(ConfigFile *cf, ConfigEntry *ce, int type, int *errs);
int stealth_config_run(ConfigFile *cf, ConfigEntry *ce, int type);
int stealth_packet(Client *from, Client *to, Client *intended_to, char **msg, int *length);
int stealth_umode_change(Client *client, long setflags, long newflags);
CMD_OVERRIDE_FUNC(stealth_ovr_privmsg);
CMD_OVERRIDE_FUNC(stealth_ovr_notice);
CMD_OVERRIDE_FUNC(stealth_ovr_tagmsg);
CMD_OVERRIDE_FUNC(stealth_ovr_invite);
CMD_OVERRIDE_FUNC(stealth_ovr_kick);
CMD_OVERRIDE_FUNC(stealth_ovr_whois);
CMD_OVERRIDE_FUNC(stealth_ovr_mode);

/* ------------------------------------------------------------------ */
/* Module init / config                                               */
/* ------------------------------------------------------------------ */

MOD_TEST()
{
	pending_char = DEFAULT_STEALTH_CHAR;
	HookAdd(modinfo->handle, HOOKTYPE_CONFIGTEST, 0, stealth_config_test);
	return MOD_SUCCESS;
}

MOD_INIT()
{
	MARK_AS_GLOBAL_MODULE(modinfo);

	stealth_char = pending_char;
	if (!UmodeAdd(modinfo->handle, stealth_char, UMODE_GLOBAL, 1, umode_allow_opers, &UMODE_STEALTH))
	{
		config_error("[stealthoper] Could not register user mode +%c. It is probably already "
		             "in use (note: +I is built-in in UnrealIRCd 6). Choose another letter in "
		             "set::" MYCONF "::usermode.", stealth_char);
		return MOD_FAILED;
	}

	HookAdd(modinfo->handle, HOOKTYPE_CONFIGRUN, 0, stealth_config_run);
	HookAdd(modinfo->handle, HOOKTYPE_PACKET, 0, stealth_packet);
	HookAdd(modinfo->handle, HOOKTYPE_UMODE_CHANGE, 0, stealth_umode_change);
	return MOD_SUCCESS;
}

MOD_LOAD()
{
	CommandOverrideAdd(modinfo->handle, "PRIVMSG", 0, stealth_ovr_privmsg);
	CommandOverrideAdd(modinfo->handle, "NOTICE", 0, stealth_ovr_notice);
	CommandOverrideAdd(modinfo->handle, "TAGMSG", 0, stealth_ovr_tagmsg);
	CommandOverrideAdd(modinfo->handle, "INVITE", 0, stealth_ovr_invite);
	CommandOverrideAdd(modinfo->handle, "KICK", 0, stealth_ovr_kick);
	CommandOverrideAdd(modinfo->handle, "WHOIS", 0, stealth_ovr_whois);
	CommandOverrideAdd(modinfo->handle, "MODE", 0, stealth_ovr_mode);
	return MOD_SUCCESS;
}

MOD_UNLOAD()
{
	return MOD_SUCCESS;
}

int stealth_config_test(ConfigFile *cf, ConfigEntry *ce, int type, int *errs)
{
	ConfigEntry *cep;
	int errors = 0;

	if (type != CONFIG_SET || !ce || !ce->name || strcmp(ce->name, MYCONF))
		return 0;

	for (cep = ce->items; cep; cep = cep->next)
	{
		if (!strcmp(cep->name, "usermode"))
		{
			if (!cep->value || strlen(cep->value) != 1 || !isalpha((unsigned char)*cep->value))
			{
				config_error("%s:%i: set::" MYCONF "::usermode must be a single letter",
				             cep->file->filename, cep->line_number);
				errors++;
			} else
			if (*cep->value == 'I')
			{
				config_error("%s:%i: set::" MYCONF "::usermode cannot be 'I': in UnrealIRCd 6 "
				             "user mode +I is built-in (hide idle time). Pick another letter, e.g. X.",
				             cep->file->filename, cep->line_number);
				errors++;
			} else {
				pending_char = *cep->value;
			}
		} else {
			config_error("%s:%i: unknown directive set::" MYCONF "::%s",
			             cep->file->filename, cep->line_number, cep->name);
			errors++;
		}
	}
	*errs = errors;
	return errors ? -1 : 1;
}

int stealth_config_run(ConfigFile *cf, ConfigEntry *ce, int type)
{
	if (type != CONFIG_SET || !ce || !ce->name || strcmp(ce->name, MYCONF))
		return 0;
	return 1; /* already handled in test phase */
}

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

/** Can 'viewer' see hidden opers? (opers, servers, remote clients) */
static int viewer_exempt(Client *viewer)
{
	return !viewer || !MyUser(viewer) || IsOper(viewer);
}

/** Is target name a channel (optionally with STATUSMSG prefix)? */
static int is_channel_target(const char *t)
{
	while (*t && strchr("~&@%+", *t))
		t++;
	return (*t == '#');
}

/** Returns the hidden user referred to by 'name' if that user must be
 * hidden from 'viewer', otherwise NULL.
 * 'name' may be: nick, @+nick, nick!user@host, nick@server, nick*=+u@h
 */
static Client *hidden_user(const char *name, Client *viewer)
{
	char nick[128];
	size_t i = 0;
	Client *acptr;

	if (!name)
		return NULL;
	while (*name && strchr("~&@%+", *name))
		name++;
	while (*name && !strchr("!*=@ ,", *name) && i < sizeof(nick) - 1)
		nick[i++] = *name++;
	nick[i] = '\0';
	if (!*nick)
		return NULL;

	acptr = find_user(nick, NULL);
	if (!acptr || acptr == viewer || !IsStealth(acptr))
		return NULL;
	return acptr;
}

static int count_stealth_opers(void)
{
	Client *acptr;
	int n = 0;

	list_for_each_entry(acptr, &client_list, client_node)
	{
		/* +H opers are already excluded from the LUSERS count by the core */
		if (IsUser(acptr) && IsOper(acptr) && IsStealth(acptr) && !IsHideOper(acptr))
			n++;
	}
	return n;
}

static int count_stealth_members(Channel *channel, Client *viewer)
{
	Member *m;
	int n = 0;

	for (m = channel->members; m; m = m->next)
		if (m->client != viewer && IsStealth(m->client))
			n++;
	return n;
}

/** Filter a separated word list (NAMES, ISON, USERHOST, MONITOR).
 * Returns number of removed entries.
 */
static int filter_word_list(const char *in, char *out, size_t outsz, char sep, Client *viewer)
{
	char buf[PKTBUFSIZE];
	char sepstr[2];
	char *p, *next;
	int removed = 0;

	sepstr[0] = sep;
	sepstr[1] = '\0';
	*out = '\0';
	strlcpy(buf, in, sizeof(buf));
	for (p = buf; p; p = next)
	{
		next = strchr(p, sep);
		if (next)
			*next++ = '\0';
		if (!*p)
			continue;
		if (hidden_user(p, viewer))
		{
			removed++;
			continue;
		}
		if (*out)
			strlcat(out, sepstr, outsz);
		strlcat(out, p, outsz);
	}
	return removed;
}

/** Filter a comma separated target list for a command issued by 'client'.
 * Writes remaining targets to 'out'. Returns number of remaining targets.
 */
static int filter_targets(Client *client, const char *list, char *out, size_t outsz, int flags)
{
	char buf[BUFSIZE];
	char *p, *next;
	int kept = 0;
	int exempt = IsOper(client);

	*out = '\0';
	strlcpy(buf, list, sizeof(buf));
	for (p = buf; p; p = next)
	{
		next = strchr(p, ',');
		if (next)
			*next++ = '\0';
		if (!*p)
			continue;

		if (is_channel_target(p))
		{
			if ((flags & TF_BLOCK_CHANNEL) && IsStealth(client))
			{
				if (!(flags & TF_QUIET))
				{
					sendnotice(client, "*** You are hidden (+%c): your message to %s was NOT sent. "
					           "Use /MODE %s -%c to become visible first.",
					           stealth_char, p, client->name, stealth_char);
				}
				continue;
			}
		} else
		if (!exempt && hidden_user(p, client))
		{
			if (flags & TF_ERR_NOSUCHNICK)
				sendnumeric(client, ERR_NOSUCHNICK, p);
			if (flags & TF_ENDOFWHOIS)
				sendnumeric(client, RPL_ENDOFWHOIS, p);
			continue;
		}

		if (*out)
			strlcat(out, ",", outsz);
		strlcat(out, p, outsz);
		kept++;
	}
	return kept;
}

/* Call the next override / real command with parv[idx] replaced.
 * We shadow 'parv' so the standard CALL_NEXT_COMMAND_OVERRIDE() macro
 * (whatever its exact arguments are in this UnrealIRCd version) picks it up.
 */
#define CALL_NEXT_WITH_PARAM(idx, value) \
	do { \
		const char *stealth_newparv[MAXPARA + 2]; \
		int stealth_i; \
		for (stealth_i = 0; stealth_i < parc && stealth_i < MAXPARA + 1; stealth_i++) \
			stealth_newparv[stealth_i] = parv[stealth_i]; \
		stealth_newparv[stealth_i] = NULL; \
		stealth_newparv[(idx)] = (value); \
		{ \
			const char **parv = stealth_newparv; \
			CALL_NEXT_COMMAND_OVERRIDE(); \
		} \
	} while (0)

#define STEALTH_FILTER_PARAM(idx, flags) \
	do { \
		char stealth_out[BUFSIZE]; \
		int stealth_idx = (idx); \
		if (!MyUser(client) || parc <= stealth_idx || BadPtr(parv[stealth_idx])) \
		{ \
			CALL_NEXT_COMMAND_OVERRIDE(); \
			return; \
		} \
		if (!filter_targets(client, parv[stealth_idx], stealth_out, sizeof(stealth_out), (flags))) \
			return; \
		if (!strcmp(stealth_out, parv[stealth_idx])) \
		{ \
			CALL_NEXT_COMMAND_OVERRIDE(); \
			return; \
		} \
		CALL_NEXT_WITH_PARAM(stealth_idx, stealth_out); \
	} while (0)

/* ------------------------------------------------------------------ */
/* Command overrides                                                  */
/* ------------------------------------------------------------------ */

CMD_OVERRIDE_FUNC(stealth_ovr_privmsg)
{
	STEALTH_FILTER_PARAM(1, TF_ERR_NOSUCHNICK|TF_BLOCK_CHANNEL);
}

CMD_OVERRIDE_FUNC(stealth_ovr_notice)
{
	STEALTH_FILTER_PARAM(1, TF_BLOCK_CHANNEL);
}

CMD_OVERRIDE_FUNC(stealth_ovr_tagmsg)
{
	STEALTH_FILTER_PARAM(1, TF_BLOCK_CHANNEL|TF_QUIET);
}

CMD_OVERRIDE_FUNC(stealth_ovr_invite)
{
	/* INVITE <nick> <#channel> */
	STEALTH_FILTER_PARAM(1, TF_ERR_NOSUCHNICK);
}

CMD_OVERRIDE_FUNC(stealth_ovr_kick)
{
	/* KICK <#channel> <nick>[,<nick>] [:reason] */
	STEALTH_FILTER_PARAM(2, TF_ERR_NOSUCHNICK);
}

CMD_OVERRIDE_FUNC(stealth_ovr_whois)
{
	/* WHOIS <nick>   or   WHOIS <server|nick> <nick> */
	if (MyUser(client) && !IsOper(client) && parc > 2 && !BadPtr(parv[1]) && hidden_user(parv[1], client))
	{
		sendnumeric(client, ERR_NOSUCHNICK, parv[2]);
		sendnumeric(client, RPL_ENDOFWHOIS, parv[2]);
		return;
	}
	STEALTH_FILTER_PARAM((parc > 2) ? 2 : 1, TF_ERR_NOSUCHNICK|TF_ENDOFWHOIS);
}

CMD_OVERRIDE_FUNC(stealth_ovr_mode)
{
	/* MODE <hiddennick> by a regular user: pretend it does not exist */
	if (MyUser(client) && !IsOper(client) && parc > 1 && !BadPtr(parv[1]) &&
	    !is_channel_target(parv[1]) && hidden_user(parv[1], client))
	{
		sendnumeric(client, ERR_NOSUCHNICK, parv[1]);
		return;
	}
	CALL_NEXT_COMMAND_OVERRIDE();
}

/* ------------------------------------------------------------------ */
/* Announce hide / unhide to channel members                          */
/* ------------------------------------------------------------------ */

static void stealth_announce(Client *client, int hide)
{
	Membership *mp;
	Member *m;
	char modebuf[64], parabuf[BUFSIZE];
	const char *p;

	if (!client->user)
		return;

	stealth_bypass = 1;
	for (mp = client->user->channel; mp; mp = mp->next)
	{
		Channel *channel = mp->channel;

		/* Build MODE line for the user's channel status (for unhide) */
		*modebuf = '\0';
		*parabuf = '\0';
		if (!hide)
		{
			size_t n = 0;
			modebuf[n++] = '+';
			for (p = mp->member_modes; p && *p && n < sizeof(modebuf) - 1; p++)
			{
				modebuf[n++] = *p;
				if (*parabuf)
					strlcat(parabuf, " ", sizeof(parabuf));
				strlcat(parabuf, client->name, sizeof(parabuf));
			}
			modebuf[n] = '\0';
		}

		for (m = channel->members; m; m = m->next)
		{
			Client *acptr = m->client;

			if (acptr == client || !MyUser(acptr) || IsOper(acptr))
				continue;

			if (hide)
			{
				sendto_one(acptr, NULL, ":%s!%s@%s PART %s :",
				           client->name, client->user->username, GetHost(client), channel->name);
			} else {
				sendto_one(acptr, NULL, ":%s!%s@%s JOIN %s",
				           client->name, client->user->username, GetHost(client), channel->name);
				if (*parabuf)
					sendto_one(acptr, NULL, ":%s MODE %s %s %s", me.name, channel->name, modebuf, parabuf);
			}
		}
	}
	stealth_bypass = 0;
}

int stealth_umode_change(Client *client, long setflags, long newflags)
{
	int was = (setflags & UMODE_STEALTH) ? 1 : 0;
	int now = (newflags & UMODE_STEALTH) ? 1 : 0;

	if (!UMODE_STEALTH || was == now || !IsUser(client))
		return 0;

	if (now)
	{
		/* Becoming hidden: make us "leave" for regular users.
		 * (stealth_bypass lets these PARTs through the packet filter)
		 */
		stealth_announce(client, 1);
		if (MyUser(client))
			sendnotice(client, "*** You are now hidden from regular users (+%c).", stealth_char);
	} else {
		stealth_announce(client, 0);
		if (MyUser(client))
			sendnotice(client, "*** You are now visible to regular users again.");
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Outgoing packet filter                                             */
/* ------------------------------------------------------------------ */

static void split_params(char *s, PktParams *P)
{
	P->n = 0;
	P->trailing = 0;
	while (s && *s && P->n < MAXPKTPARAMS)
	{
		while (*s == ' ')
			s++;
		if (!*s)
			break;
		if (*s == ':')
		{
			P->v[P->n++] = s + 1;
			P->trailing = 1;
			break;
		}
		P->v[P->n++] = s;
		s = strchr(s, ' ');
		if (!s)
			break;
		*s++ = '\0';
	}
}

static void rebuild_line(const char *tags, const char *prefix, const char *cmd, PktParams *P, char **msg, int *length)
{
	static char outbuf[PKTBUFSIZE];
	int i;

	*outbuf = '\0';
	if (tags)
	{
		strlcat(outbuf, tags, sizeof(outbuf));
		strlcat(outbuf, " ", sizeof(outbuf));
	}
	if (prefix)
	{
		strlcat(outbuf, ":", sizeof(outbuf));
		strlcat(outbuf, prefix, sizeof(outbuf));
		strlcat(outbuf, " ", sizeof(outbuf));
	}
	strlcat(outbuf, cmd, sizeof(outbuf));
	for (i = 0; i < P->n; i++)
	{
		strlcat(outbuf, " ", sizeof(outbuf));
		if ((i == P->n - 1) && P->trailing)
			strlcat(outbuf, ":", sizeof(outbuf));
		strlcat(outbuf, P->v[i], sizeof(outbuf));
	}
	strlcat(outbuf, "\r\n", sizeof(outbuf));
	*msg = outbuf;
	*length = strlen(outbuf);
}

#define DROP_PACKET() do { *msg = NULL; return 0; } while (0)

int stealth_packet(Client *from, Client *to, Client *intended_to, char **msg, int *length)
{
	char line[PKTBUFSIZE];
	char newlist[PKTBUFSIZE];
	char numbuf[32];
	char empty[1] = "";
	char *tags = NULL, *prefix = NULL, *cmd, *rest, *p;
	Client *src;
	PktParams P;
	int len, changed = 0, i;

	/* Only filter data sent to local, regular (non-oper) users */
	if (stealth_bypass || !UMODE_STEALTH || !msg || !*msg || !length || !to || (to == &me) || viewer_exempt(to))
		return 0;

	len = *length;
	if (len <= 0 || len >= (int)sizeof(line))
		return 0;
	memcpy(line, *msg, len);
	line[len] = '\0';
	while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r'))
		line[--len] = '\0';

	p = line;
	if (*p == '@')
	{
		tags = p;
		p = strchr(p, ' ');
		if (!p)
			return 0;
		*p++ = '\0';
	}
	if (*p == ':')
	{
		prefix = p + 1;
		p = strchr(p, ' ');
		if (!p)
			return 0;
		*p++ = '\0';
	}
	cmd = p;
	p = strchr(p, ' ');
	if (p)
	{
		*p++ = '\0';
		rest = p;
	} else {
		rest = empty;
	}

	/* 1) Anything coming FROM a hidden user */
	if (prefix && (src = hidden_user(prefix, to)))
	{
		if (!strcasecmp(cmd, "PRIVMSG") || !strcasecmp(cmd, "NOTICE") ||
		    !strcasecmp(cmd, "TAGMSG") || !strcasecmp(cmd, "INVITE"))
		{
			return 0; /* deliberate direct contact by the oper */
		}
		if (!strcasecmp(cmd, "MODE") || !strcasecmp(cmd, "KICK") || !strcasecmp(cmd, "TOPIC"))
		{
			prefix = me.name; /* show as done by the server */
			changed = 1;
		} else {
			DROP_PACKET(); /* JOIN, PART, QUIT, NICK, AWAY, CHGHOST, SETNAME, ACCOUNT, ... */
		}
	}

	split_params(rest, &P);

	/* 2) Someone KICKs a hidden user: don't show it */
	if (!strcasecmp(cmd, "KICK") && P.n >= 2 && hidden_user(P.v[1], to))
		DROP_PACKET();

	/* 3) Numerics */
	if (isdigit((unsigned char)cmd[0]) && isdigit((unsigned char)cmd[1]) &&
	    isdigit((unsigned char)cmd[2]) && !cmd[3])
	{
		int num = atoi(cmd);

		switch (num)
		{
			case 353: /* RPL_NAMREPLY: me = #chan :names */
				if (P.n >= 4 && filter_word_list(P.v[3], newlist, sizeof(newlist), ' ', to))
				{
					if (!*newlist)
						DROP_PACKET();
					P.v[3] = newlist;
					changed = 1;
				}
				break;

			case 352: /* RPL_WHOREPLY: me #chan user host server nick ... */
				if (P.n >= 6 && hidden_user(P.v[5], to))
					DROP_PACKET();
				break;

			case 354: /* RPL_WHOSPCRPL (WHOX): fields vary, check all non-trailing */
				for (i = 1; i < P.n; i++)
				{
					if ((i == P.n - 1) && P.trailing)
						break;
					if (hidden_user(P.v[i], to))
						DROP_PACKET();
				}
				break;

			case 302: /* RPL_USERHOST */
			case 340: /* RPL_USERIP */
			case 303: /* RPL_ISON */
				if (P.n >= 2 && filter_word_list(P.v[P.n-1], newlist, sizeof(newlist), ' ', to))
				{
					P.v[P.n-1] = newlist;
					changed = 1;
				}
				break;

			case 730: /* RPL_MONONLINE */
				if (P.n >= 2 && filter_word_list(P.v[P.n-1], newlist, sizeof(newlist), ',', to))
				{
					if (!*newlist)
						DROP_PACKET();
					P.v[P.n-1] = newlist;
					changed = 1;
				}
				break;

			case 600: /* RPL_LOGON (WATCH) */
			case 601: /* RPL_LOGOFF */
			case 604: /* RPL_NOWON */
				if (P.n >= 2 && hidden_user(P.v[1], to))
					DROP_PACKET();
				break;

			case 252: /* RPL_LUSEROP: me N :operator(s) online */
				if (P.n >= 2)
				{
					int hidden = count_stealth_opers();
					if (hidden > 0)
					{
						int cnt = atoi(P.v[1]) - hidden;
						if (cnt <= 0)
							DROP_PACKET();
						snprintf(numbuf, sizeof(numbuf), "%d", cnt);
						P.v[1] = numbuf;
						changed = 1;
					}
				}
				break;

			case 322: /* RPL_LIST: me #chan N :topic */
				if (P.n >= 3)
				{
					Channel *channel = find_channel(P.v[1]);
					int hidden = channel ? count_stealth_members(channel, to) : 0;
					if (hidden > 0)
					{
						int cnt = atoi(P.v[2]) - hidden;
						if (cnt <= 0)
							DROP_PACKET();
						snprintf(numbuf, sizeof(numbuf), "%d", cnt);
						P.v[2] = numbuf;
						changed = 1;
					}
				}
				break;

			case 333: /* RPL_TOPICWHOTIME: me #chan setter ts */
				if (P.n >= 3 && hidden_user(P.v[2], to))
				{
					P.v[2] = me.name;
					changed = 1;
				}
				break;

			case 367: /* RPL_BANLIST:    me #chan mask setter ts */
			case 346: /* RPL_INVITELIST */
			case 348: /* RPL_EXCEPTLIST */
				if (P.n >= 4 && hidden_user(P.v[3], to))
				{
					P.v[3] = me.name;
					changed = 1;
				}
				break;

			default:
				break;
		}
	}

	if (changed)
		rebuild_line(tags, prefix, cmd, &P, msg, length);

	return 0;
}

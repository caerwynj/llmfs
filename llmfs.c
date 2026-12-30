#include <lib9.h>
#include <styxserver.h>
#include "llama_engine.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>

/*
 * llmfs: Styx (9P2000) file server for local LLM inference via llama.cpp.
 * Interface matches limbo-llmfs (used by Inferno agent(1), claw(1), voice(1)):
 *
 *   /clone
 *   /info
 *   /<N>/ctl
 *   /<N>/data
 *   /<N>/status
 *   /<N>/system
 *   /<N>/tools
 *   /<N>/tool_choice
 *   /<N>/messages/clone
 *   /<N>/messages/<M>/role
 *   /<N>/messages/<M>/content
 *   /<N>/messages/<M>/name
 *   /<N>/messages/<M>/tool_call_id
 *   /<N>/messages/<M>/tool_calls
 *   /<N>/messages/<M>/finish_reason
 */

enum {
	StateIdle = 0,
	StatePrompting,
	StateGenerating,
	StateDone
};

static const char *statenames[] = {
	"Idle", "Prompting", "Generating", "Done"
};

enum {
	ModeData = 0,
	ModeChat
};

/* File types encoded in low 5 bits of Qid.path (Qroot=0 is defined in styxserver.h) */
enum {
	Qclone = 1,
	Qinfo = 2,
	Qdir = 3,
	Qctl,
	Qdata,
	Qstatus,
	Qsystem,
	Qtools,
	Qtoolchoice,
	Qmessages,
	Qmsgclone,
	Qmsg,
	Qmrole,
	Qmcontent,
	Qmname,
	Qmtoolcallid,
	Qmtoolcalls,
	Qmfinish
};

#define TYPEBITS  5
#define TYPEMASK  0x1FULL
#define CONNSHIFT 5
#define CONNMASK  0xFFFFULL
#define TURNSHIFT 21
#define TURNMASK  0xFFFFULL
#define GENSHIFT  37

static inline int qtype(u64int p)   { return (int)(p & TYPEMASK); }
static inline int qconnid(u64int p) { return (int)((p >> CONNSHIFT) & CONNMASK); }
static inline int qturnix(u64int p) { return (int)((p >> TURNSHIFT) & TURNMASK); }

static inline u64int mkpath(int connid, int turnix, int qt, u64int gen)
{
	return (gen << GENSHIFT)
		| (((u64int)turnix & TURNMASK) << TURNSHIFT)
		| (((u64int)connid & CONNMASK) << CONNSHIFT)
		| ((u64int)qt & TYPEMASK);
}

typedef struct Msg Msg;
struct Msg {
	char *role;
	char *content;
	char *mname;
	char *tool_call_id;
	char *tool_calls;
	char *finish_reason;
	u64int dir_qid;
};

typedef struct LlmConn LlmConn;
struct LlmConn {
	int id;
	int state;
	int mode;

	char *model;
	char *system_prompt;
	char *tools_md;
	char *tool_choice;
	int transform;
	int enable_thinking;

	char *data_prompt;
	char *output;
	char *outerr;

	float temp;
	float top_p;
	int max_tokens;
	int seed;

	u64int dir_qid;
	u64int messages_qid;

	Msg **messages;
	int n_messages;	/* capacity of messages array (gaps allowed) */

	LlmConn *next;
};

static Styxserver *server;
static LlmEngine *engine;
static LlmConn *conns;
static int next_conn_id = 1;
static u64int next_gen = 1;

static float global_temp = 0.7f;
static float global_top_p = 0.95f;
static int global_ctx_size = 16384;
static int global_threads = 4;
static int global_thinking = 1;
static char *global_template = NULL;
static char *global_model_name = NULL;

static char *
xstrdup(const char *s)
{
	if(!s) s = "";
	size_t n = strlen(s);
	char *p = malloc(n + 1);
	if(p) memcpy(p, s, n + 1);
	return p;
}

static void
str_set_write(char **dst, vlong off, const char *buf, ulong n, int strip_nl)
{
	if(off == 0 || *dst == NULL) {
		free(*dst);
		*dst = malloc(n + 1);
		if(*dst) {
			memcpy(*dst, buf, n);
			(*dst)[n] = '\0';
		}
	} else {
		size_t cur = strlen(*dst);
		size_t end = (size_t)off + n;
		if(end > cur) {
			*dst = realloc(*dst, end + 1);
			if((size_t)off > cur)
				memset(*dst + cur, 0, (size_t)off - cur);
			(*dst)[end] = '\0';
		}
		memcpy(*dst + off, buf, n);
	}
	if(strip_nl && *dst) {
		size_t len = strlen(*dst);
		while(len > 0 && ((*dst)[len - 1] == '\n' || (*dst)[len - 1] == '\r'))
			(*dst)[--len] = '\0';
	}
}

static void
read_str_slice(const char *s, char *buf, ulong *n, vlong off)
{
	if(!s) s = "";
	vlong m = (vlong)strlen(s);
	if(off >= m) {
		*n = 0;
		return;
	}
	if(off + (vlong)*n > m)
		*n = (ulong)(m - off);
	memmove(buf, s + off, *n);
}

static void
freemsg(Msg *m)
{
	if(!m) return;
	free(m->role);
	free(m->content);
	free(m->mname);
	free(m->tool_call_id);
	free(m->tool_calls);
	free(m->finish_reason);
	free(m);
}

static LlmConn *
getconn(int id)
{
	for(LlmConn *c = conns; c != nil; c = c->next)
		if(c->id == id)
			return c;
	return nil;
}

static void
clear_all_messages(LlmConn *c)
{
	for(int i = 0; i < c->n_messages; i++) {
		if(c->messages[i]) {
			if(c->messages[i]->dir_qid)
				styxrmfile(server, c->messages[i]->dir_qid);
			freemsg(c->messages[i]);
			c->messages[i] = NULL;
		}
	}
	free(c->messages);
	c->messages = NULL;
	c->n_messages = 0;
}

static void
freeconn(LlmConn *c)
{
	LlmConn **l;
	for(l = &conns; *l != nil; l = &(*l)->next) {
		if(*l == c) {
			*l = c->next;
			break;
		}
	}
	clear_all_messages(c);
	free(c->model);
	free(c->system_prompt);
	free(c->tools_md);
	free(c->tool_choice);
	free(c->data_prompt);
	free(c->output);
	free(c->outerr);
	free(c);
}

static LlmConn *
newconn(void)
{
	LlmConn *c = calloc(1, sizeof(LlmConn));
	c->id = next_conn_id++;
	c->state = StateIdle;
	c->mode = ModeData;
	c->model = xstrdup(llm_engine_model_name(engine));
	c->system_prompt = xstrdup("");
	c->tools_md = xstrdup("");
	c->tool_choice = xstrdup("");
	c->transform = 1;
	c->enable_thinking = global_thinking;
	c->data_prompt = xstrdup("");
	c->output = xstrdup("");
	c->outerr = NULL;
	c->temp = global_temp;
	c->top_p = global_top_p;
	c->max_tokens = -1;
	c->seed = -1;
	c->next = conns;
	conns = c;

	char buf[32];
	snprint(buf, sizeof(buf), "%d", c->id);
	u64int g = next_gen++;

	c->dir_qid = mkpath(c->id, 0, Qdir, g);
	c->messages_qid = mkpath(c->id, 0, Qmessages, g);

	styxadddir(server, Qroot, c->dir_qid, buf, 0777|DMDIR, "inferno");
	styxaddfile(server, c->dir_qid, mkpath(c->id, 0, Qctl, g), "ctl", 0666, "inferno");
	styxaddfile(server, c->dir_qid, mkpath(c->id, 0, Qdata, g), "data", 0666, "inferno");
	styxaddfile(server, c->dir_qid, mkpath(c->id, 0, Qstatus, g), "status", 0444, "inferno");
	styxaddfile(server, c->dir_qid, mkpath(c->id, 0, Qsystem, g), "system", 0666, "inferno");
	styxaddfile(server, c->dir_qid, mkpath(c->id, 0, Qtools, g), "tools", 0666, "inferno");
	styxaddfile(server, c->dir_qid, mkpath(c->id, 0, Qtoolchoice, g), "tool_choice", 0666, "inferno");
	styxadddir(server, c->dir_qid, c->messages_qid, "messages", 0777|DMDIR, "inferno");
	styxaddfile(server, c->messages_qid, mkpath(c->id, 0, Qmsgclone, g), "clone", 0666, "inferno");

	return c;
}

static int
newturn(LlmConn *c)
{
	int i;
	for(i = 0; i < c->n_messages; i++) {
		if(c->messages[i] == NULL)
			break;
	}
	if(i >= c->n_messages) {
		int ncap = (c->n_messages == 0) ? 8 : c->n_messages * 2;
		c->messages = realloc(c->messages, ncap * sizeof(Msg *));
		for(int j = c->n_messages; j < ncap; j++)
			c->messages[j] = NULL;
		c->n_messages = ncap;
	}
	Msg *m = calloc(1, sizeof(Msg));
	m->role = xstrdup("");
	m->content = xstrdup("");
	m->mname = xstrdup("");
	m->tool_call_id = xstrdup("");
	m->tool_calls = xstrdup("");
	m->finish_reason = xstrdup("");

	char name[32];
	snprint(name, sizeof(name), "%d", i);
	u64int g = next_gen++;
	m->dir_qid = mkpath(c->id, i, Qmsg, g);

	styxadddir(server, c->messages_qid, m->dir_qid, name, 0777|DMDIR, "inferno");
	styxaddfile(server, m->dir_qid, mkpath(c->id, i, Qmrole, g), "role", 0666, "inferno");
	styxaddfile(server, m->dir_qid, mkpath(c->id, i, Qmcontent, g), "content", 0666, "inferno");
	styxaddfile(server, m->dir_qid, mkpath(c->id, i, Qmname, g), "name", 0666, "inferno");
	styxaddfile(server, m->dir_qid, mkpath(c->id, i, Qmtoolcallid, g), "tool_call_id", 0666, "inferno");
	styxaddfile(server, m->dir_qid, mkpath(c->id, i, Qmtoolcalls, g), "tool_calls", 0444, "inferno");
	styxaddfile(server, m->dir_qid, mkpath(c->id, i, Qmfinish, g), "finish_reason", 0444, "inferno");

	c->messages[i] = m;
	return i;
}

static void
trim_oldest(LlmConn *c, int n)
{
	for(int i = 0; i < c->n_messages && n > 0; i++) {
		if(c->messages[i] != NULL) {
			if(c->messages[i]->dir_qid)
				styxrmfile(server, c->messages[i]->dir_qid);
			freemsg(c->messages[i]);
			c->messages[i] = NULL;
			n--;
		}
	}
}

static void
trim_keep(LlmConn *c, int k)
{
	int live = 0;
	for(int i = 0; i < c->n_messages; i++)
		if(c->messages[i] != NULL)
			live++;
	if(live <= k)
		return;
	trim_oldest(c, live - k);
}

static void
run_chat_send(LlmConn *c)
{
	c->state = StateGenerating;
	c->mode = ModeChat;

	LlmMessage *lmsgs = NULL;
	int n_lmsgs = 0;
	if(c->n_messages > 0) {
		lmsgs = calloc(c->n_messages, sizeof(LlmMessage));
		for(int i = 0; i < c->n_messages; i++) {
			Msg *m = c->messages[i];
			if(!m) continue;
			lmsgs[n_lmsgs].role = m->role;
			lmsgs[n_lmsgs].content = m->content;
			lmsgs[n_lmsgs].name = m->mname;
			lmsgs[n_lmsgs].tool_call_id = m->tool_call_id;
			lmsgs[n_lmsgs].tool_calls_json = m->tool_calls;
			n_lmsgs++;
		}
	}

	LlmGenParams gp;
	memset(&gp, 0, sizeof(gp));
	gp.temp = c->temp;
	gp.top_p = c->top_p;
	gp.max_tokens = c->max_tokens;
	gp.seed = c->seed;
	gp.enable_thinking = c->enable_thinking;
	gp.transform = c->transform;
	gp.tool_choice = c->tool_choice;

	LlmGenResult res;
	llm_engine_generate_chat(engine, c->system_prompt, c->tools_md, lmsgs, n_lmsgs, &gp, &res);
	free(lmsgs);

	int ti = newturn(c);
	Msg *am = c->messages[ti];
	free(am->role);
	am->role = xstrdup("assistant");

	free(c->outerr);
	if(res.error != NULL) {
		free(am->content);
		free(am->tool_calls);
		free(am->finish_reason);
		am->content = xstrdup("");
		am->tool_calls = xstrdup("");
		am->finish_reason = xstrdup("error");
		c->outerr = xstrdup(res.error);
		fprintf(stderr, "llmfs[%d]: chat error: %s\n", c->id, res.error);
	} else {
		free(am->content);
		free(am->tool_calls);
		free(am->finish_reason);
		am->content = xstrdup(res.content);
		am->tool_calls = xstrdup(res.tool_calls_json);
		am->finish_reason = xstrdup(res.finish_reason);
		c->outerr = NULL;
		fprintf(stderr, "llmfs[%d]: turn %d done (prompt=%d gen=%d finish=%s)\n",
			c->id, ti, res.prompt_tokens, res.completion_tokens, am->finish_reason);
	}
	llm_gen_result_free(&res);
	c->state = StateDone;
}

static void
run_data_generate(LlmConn *c)
{
	c->state = StateGenerating;
	c->mode = ModeData;

	LlmGenParams gp;
	memset(&gp, 0, sizeof(gp));
	gp.temp = c->temp;
	gp.top_p = c->top_p;
	gp.max_tokens = c->max_tokens;
	gp.seed = c->seed;
	gp.enable_thinking = c->enable_thinking;
	gp.transform = c->transform;
	gp.tool_choice = "";

	LlmGenResult res;
	llm_engine_generate_raw(engine, c->data_prompt, &gp, &res);

	free(c->output);
	free(c->outerr);
	if(res.error != NULL) {
		c->output = xstrdup("");
		c->outerr = xstrdup(res.error);
		fprintf(stderr, "llmfs[%d]: data error: %s\n", c->id, res.error);
	} else {
		c->output = xstrdup(res.content);
		c->outerr = NULL;
		fprintf(stderr, "llmfs[%d]: data done (prompt=%d gen=%d)\n",
			c->id, res.prompt_tokens, res.completion_tokens);
	}
	llm_gen_result_free(&res);
	c->state = StateDone;
}

static char *
parsectl(LlmConn *c, const char *raw)
{
	char *copy = xstrdup(raw);
	char *saveptr = NULL;
	char *line = strtok_r(copy, "\r\n", &saveptr);
	int did_cmd = 0;

	while(line != NULL) {
		char *p = line;
		while(*p == ' ' || *p == '\t') p++;
		if(*p == '\0') {
			line = strtok_r(NULL, "\r\n", &saveptr);
			continue;
		}
		did_cmd = 1;

		char *toks[8];
		int nt = 0;
		char *sp2 = NULL;
		char *tk = strtok_r(p, " \t", &sp2);
		while(tk != NULL && nt < 8) {
			toks[nt++] = tk;
			tk = strtok_r(NULL, " \t", &sp2);
		}
		if(nt == 0) {
			line = strtok_r(NULL, "\r\n", &saveptr);
			continue;
		}

		if(strcmp(toks[0], "temp") == 0) {
			if(nt < 2) { free(copy); return Ebadarg; }
			c->temp = (float)atof(toks[1]);
		} else if(strcmp(toks[0], "top") == 0) {
			if(nt < 2) { free(copy); return Ebadarg; }
			c->top_p = (float)atof(toks[1]);
		} else if(strcmp(toks[0], "max_tokens") == 0) {
			if(nt < 2) { free(copy); return Ebadarg; }
			c->max_tokens = atoi(toks[1]);
		} else if(strcmp(toks[0], "seed") == 0) {
			if(nt < 2) { free(copy); return Ebadarg; }
			c->seed = atoi(toks[1]);
		} else if(strcmp(toks[0], "mode") == 0) {
			/* accepted for compatibility */
		} else if(strcmp(toks[0], "model") == 0) {
			if(nt < 2) { free(copy); return Ebadarg; }
			free(c->model);
			c->model = xstrdup(toks[1]);
		} else if(strcmp(toks[0], "tool_choice") == 0) {
			if(nt < 2) { free(copy); return Ebadarg; }
			free(c->tool_choice);
			c->tool_choice = xstrdup(toks[1]);
		} else if(strcmp(toks[0], "transform") == 0) {
			if(nt < 2) { free(copy); return Ebadarg; }
			if(strcmp(toks[1], "on") == 0) c->transform = 1;
			else if(strcmp(toks[1], "off") == 0) c->transform = 0;
			else { free(copy); return Ebadarg; }
		} else if(strcmp(toks[0], "thinking") == 0) {
			if(nt < 2) { free(copy); return Ebadarg; }
			if(strcmp(toks[1], "on") == 0) c->enable_thinking = 1;
			else if(strcmp(toks[1], "off") == 0) c->enable_thinking = 0;
			else { free(copy); return Ebadarg; }
		} else if(strcmp(toks[0], "send") == 0) {
			if(c->state == StateGenerating) {
				free(copy);
				return "busy";
			}
			int nm = 0;
			for(int j = 0; j < c->n_messages; j++)
				if(c->messages[j] != NULL) nm++;
			if(nm == 0 && (!c->system_prompt || c->system_prompt[0] == '\0')) {
				free(copy);
				return "no messages";
			}
			run_chat_send(c);
		} else if(strcmp(toks[0], "cancel") == 0) {
			if(c->state != StateGenerating) {
				free(copy);
				return "not generating";
			}
			c->state = StateIdle;
			free(c->outerr);
			c->outerr = xstrdup("cancelled");
		} else if(strcmp(toks[0], "trim") == 0) {
			if(nt < 2) { free(copy); return Ebadarg; }
			if(strcmp(toks[1], "keep") == 0) {
				if(nt < 3) { free(copy); return Ebadarg; }
				trim_keep(c, atoi(toks[2]));
			} else {
				trim_oldest(c, atoi(toks[1]));
			}
		} else if(strcmp(toks[0], "reset") == 0) {
			c->state = StateIdle;
			c->mode = ModeData;
			free(c->system_prompt); c->system_prompt = xstrdup("");
			free(c->tools_md);      c->tools_md = xstrdup("");
			free(c->tool_choice);   c->tool_choice = xstrdup("");
			free(c->data_prompt);   c->data_prompt = xstrdup("");
			free(c->output);        c->output = xstrdup("");
			free(c->outerr);        c->outerr = NULL;
			clear_all_messages(c);
		} else {
			free(copy);
			return "unknown ctl command";
		}
		line = strtok_r(NULL, "\r\n", &saveptr);
	}

	free(copy);
	if(!did_cmd)
		return Ebadarg;
	return nil;
}

static char *
fsopen(Qid *qid, int mode)
{
	if(qid->path == Qclone) {
		LlmConn *c = newconn();
		Styxfile *f = styxfindfile(server, c->dir_qid);
		if(f != nil) {
			for(Styxfile *ch = f->child; ch != nil; ch = ch->sibling) {
				if(strcmp(ch->d.name, "ctl") == 0) {
					*qid = ch->d.qid;
					break;
				}
			}
		}
		return nil;
	}

	int qt = qtype(qid->path);
	int cid = qconnid(qid->path);
	if(cid > 0) {
		LlmConn *c = getconn(cid);
		if(!c) return Enonexist;

		if(qt == Qmsgclone) {
			int idx = newturn(c);
			qid->vers = (ulong)idx;
			return nil;
		}

		if(mode & OTRUNC) {
			int ti = qturnix(qid->path);
			Msg *m = (ti >= 0 && ti < c->n_messages) ? c->messages[ti] : NULL;
			switch(qt) {
			case Qdata:
				free(c->data_prompt);
				c->data_prompt = xstrdup("");
				c->state = StatePrompting;
				c->mode = ModeData;
				break;
			case Qsystem:
				free(c->system_prompt);
				c->system_prompt = xstrdup("");
				break;
			case Qtools:
				free(c->tools_md);
				c->tools_md = xstrdup("");
				break;
			case Qtoolchoice:
				free(c->tool_choice);
				c->tool_choice = xstrdup("");
				break;
			case Qmrole:
				if(m) { free(m->role); m->role = xstrdup(""); }
				break;
			case Qmcontent:
				if(m) { free(m->content); m->content = xstrdup(""); }
				break;
			case Qmname:
				if(m) { free(m->mname); m->mname = xstrdup(""); }
				break;
			case Qmtoolcallid:
				if(m) { free(m->tool_call_id); m->tool_call_id = xstrdup(""); }
				break;
			}
		}
	}
	return nil;
}

static char *
fsclose(Qid qid, int mode)
{
	int qt = qtype(qid.path);
	int cid = qconnid(qid.path);
	if(cid > 0 && qt == Qdata && (mode & 3) != OREAD) {
		LlmConn *c = getconn(cid);
		if(c && c->state == StatePrompting && c->mode == ModeData) {
			run_data_generate(c);
		}
	}
	return nil;
}

static char *
fsremove(Qid qid)
{
	int qt = qtype(qid.path);
	int cid = qconnid(qid.path);
	if(cid <= 0)
		return Eperm;

	LlmConn *c = getconn(cid);
	if(!c)
		return Enonexist;

	if(qt == Qmsg) {
		int ti = qturnix(qid.path);
		if(ti < 0 || ti >= c->n_messages || c->messages[ti] == NULL)
			return Enonexist;
		freemsg(c->messages[ti]);
		c->messages[ti] = NULL;
		styxrmfile(server, qid.path);
		return nil;
	}
	if(qt == Qdir) {
		u64int dq = c->dir_qid;
		freeconn(c);
		styxrmfile(server, dq);
		return nil;
	}
	return Eperm;
}

static char *
fsread(Qid qid, char *buf, ulong *n, vlong off)
{
	if(qid.path == Qinfo) {
		read_str_slice(llm_engine_info(engine), buf, n, off);
		return nil;
	}

	int qt = qtype(qid.path);
	int cid = qconnid(qid.path);
	if(cid <= 0)
		return Enonexist;

	LlmConn *c = getconn(cid);
	if(!c)
		return Enonexist;

	char numbuf[32];
	int ti = qturnix(qid.path);
	Msg *m = (ti >= 0 && ti < c->n_messages) ? c->messages[ti] : NULL;

	switch(qt) {
	case Qctl:
		snprint(numbuf, sizeof(numbuf), "%d", c->id);
		read_str_slice(numbuf, buf, n, off);
		return nil;
	case Qmsgclone:
		snprint(numbuf, sizeof(numbuf), "%d", (int)qid.vers);
		read_str_slice(numbuf, buf, n, off);
		return nil;
	case Qstatus:
		read_str_slice(statenames[c->state], buf, n, off);
		return nil;
	case Qsystem:
		read_str_slice(c->system_prompt, buf, n, off);
		return nil;
	case Qtools:
		read_str_slice(c->tools_md, buf, n, off);
		return nil;
	case Qtoolchoice:
		read_str_slice(c->tool_choice, buf, n, off);
		return nil;
	case Qdata:
		if(c->state == StateDone && c->mode == ModeData) {
			if(c->outerr != NULL)
				return c->outerr;
			read_str_slice(c->output, buf, n, off);
		} else {
			*n = 0;
		}
		return nil;
	case Qmrole:
		if(!m) return Enonexist;
		read_str_slice(m->role, buf, n, off);
		return nil;
	case Qmcontent:
		if(!m) return Enonexist;
		if(strcmp(m->finish_reason, "error") == 0 && c->outerr != NULL)
			return c->outerr;
		read_str_slice(m->content, buf, n, off);
		return nil;
	case Qmname:
		if(!m) return Enonexist;
		read_str_slice(m->mname, buf, n, off);
		return nil;
	case Qmtoolcallid:
		if(!m) return Enonexist;
		read_str_slice(m->tool_call_id, buf, n, off);
		return nil;
	case Qmtoolcalls:
		if(!m) return Enonexist;
		read_str_slice(m->tool_calls, buf, n, off);
		return nil;
	case Qmfinish:
		if(!m) return Enonexist;
		read_str_slice(m->finish_reason, buf, n, off);
		return nil;
	default:
		return Eperm;
	}
}

static char *
fswrite(Qid qid, char *buf, ulong *n, vlong off)
{
	int qt = qtype(qid.path);
	int cid = qconnid(qid.path);
	if(cid <= 0)
		return Eperm;

	LlmConn *c = getconn(cid);
	if(!c)
		return Enonexist;

	int ti = qturnix(qid.path);
	Msg *m = (ti >= 0 && ti < c->n_messages) ? c->messages[ti] : NULL;

	switch(qt) {
	case Qctl: {
		char *cmd = malloc(*n + 1);
		if(!cmd) return Enomem;
		memcpy(cmd, buf, *n);
		cmd[*n] = '\0';
		char *err = parsectl(c, cmd);
		free(cmd);
		return err;
	}
	case Qdata:
		str_set_write(&c->data_prompt, off, buf, *n, 0);
		c->state = StatePrompting;
		c->mode = ModeData;
		return nil;
	case Qsystem:
		str_set_write(&c->system_prompt, off, buf, *n, 0);
		return nil;
	case Qtools:
		str_set_write(&c->tools_md, off, buf, *n, 0);
		return nil;
	case Qtoolchoice:
		str_set_write(&c->tool_choice, off, buf, *n, 1);
		return nil;
	case Qmrole:
		if(!m) return Enonexist;
		str_set_write(&m->role, off, buf, *n, 1);
		return nil;
	case Qmcontent:
		if(!m) return Enonexist;
		str_set_write(&m->content, off, buf, *n, 0);
		return nil;
	case Qmname:
		if(!m) return Enonexist;
		str_set_write(&m->mname, off, buf, *n, 1);
		return nil;
	case Qmtoolcallid:
		if(!m) return Enonexist;
		if(!m->role || m->role[0] == '\0') {
			free(m->role);
			m->role = xstrdup("tool");
		}
		str_set_write(&m->tool_call_id, off, buf, *n, 1);
		return nil;
	default:
		return Eperm;
	}
}

static Styxops ops = {
	nil, nil, nil, nil,
	fsopen, nil, fsread, fswrite, fsclose, fsremove, nil, nil,
};

void
main(int argc, char **argv)
{
	Styxserver s;
	char *port = "6701";
	char *model_path = NULL;

	for(int i = 1; i < argc; i++) {
		if(strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
			port = argv[++i];
		} else if(strcmp(argv[i], "--template") == 0 && i + 1 < argc) {
			global_template = argv[++i];
		} else if(strcmp(argv[i], "--ctx-size") == 0 && i + 1 < argc) {
			global_ctx_size = atoi(argv[++i]);
		} else if(strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
			global_threads = atoi(argv[++i]);
		} else if(strcmp(argv[i], "--model-name") == 0 && i + 1 < argc) {
			global_model_name = argv[++i];
		} else if(strcmp(argv[i], "--temp") == 0 && i + 1 < argc) {
			global_temp = (float)atof(argv[++i]);
		} else if(strcmp(argv[i], "--top-p") == 0 && i + 1 < argc) {
			global_top_p = (float)atof(argv[++i]);
		} else if(strcmp(argv[i], "--no-thinking") == 0) {
			global_thinking = 0;
		} else if(strcmp(argv[i], "-D") == 0) {
			styxdebug();
		} else if(argv[i][0] != '-' && !model_path) {
			model_path = argv[i];
		}
	}

	if(!model_path) {
		fprintf(stderr, "Usage: llmfs [--port <port>] [--ctx-size <n>] [--threads <n>] [--template <name>] [--model-name <name>] [--no-thinking] [-D] <model.gguf>\n");
		exits("usage");
	}

	fprintf(stderr, "llmfs: loading %s (ctx=%d threads=%d thinking=%d)...\n",
		model_path, global_ctx_size, global_threads, global_thinking);

	engine = llm_engine_init(model_path, global_model_name, global_template,
		global_ctx_size, global_threads, global_thinking);
	if(!engine) {
		fprintf(stderr, "llmfs: failed to initialize llama engine\n");
		exits("model failed");
	}

	fprintf(stderr, "llmfs: loaded model '%s' (ctx=%d)\n",
		llm_engine_model_name(engine), llm_engine_ctx_size(engine));
	fprintf(stderr, "llmfs: listening on styx port %s\n", port);

	server = &s;
	styxinit(&s, &ops, port, 0777, 1);
	styxaddfile(&s, Qroot, Qclone, "clone", 0666, "inferno");
	styxaddfile(&s, Qroot, Qinfo, "info", 0444, "inferno");

	for(;;) {
		styxwait(&s);
		styxprocess(&s);
	}

	llm_engine_free(engine);
	exits(nil);
}

#undef malloc
#undef free
#undef calloc
#undef realloc

void *kmalloc(size_t size) { return malloc(size); }
void  kfree(void *ptr) { free(ptr); }
void *kcalloc(size_t nmemb, size_t size) { return calloc(nmemb, size); }
void *krealloc(void *ptr, size_t size) { return realloc(ptr, size); }

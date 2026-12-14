/*
 * PTZ Camera (RTSP + Gamepad) — OBS Studio native plugin
 *
 * เพิ่ม Source ชนิดใหม่ "PTZ Camera (RTSP + จอย)" ในเมนู Sources > +
 *  - ภาพ: RTSP/RTMP/HTTP (ใช้ตัวถอดรหัส ffmpeg ที่มากับ OBS)
 *  - PTZ: ONVIF (WS-Security digest) ผ่าน WinHTTP
 *  - จอยเกม: XInput (Xbox / จอยที่เป็นโหมด XInput)
 *
 * ปุ่มจอย:
 *   Left Stick = Pan/Tilt | Right Stick = Zoom
 *   A/B/X/Y = Preset 1-4 | Back(ค้าง)+A/B/X/Y = บันทึก Preset
 *   LB/RB = สลับกล้อง | Start = หยุด
 *   D-pad ขึ้น/ลง = ปรับความเร็ว Pan/Tilt | D-pad ขวา/ซ้าย = ปรับความเร็ว Zoom
 */

#include <obs-module.h>
#include <plugin-support.h>

OBS_DECLARE_MODULE()
OBS_MODULE_USE_DEFAULT_LOCALE(PLUGIN_NAME, "en-US")

#ifndef _WIN32

bool obs_module_load(void)
{
	obs_log(LOG_INFO, "PTZ RTSP Camera รองรับเฉพาะ Windows (ไม่ได้ลงทะเบียน source)");
	return true;
}

void obs_module_unload(void) {}

#else /* ============================ Windows ============================ */

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <xinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "xinput.lib")

#define SOURCE_ID "ptz_rtsp_camera"
#define MAX_RESP (512 * 1024)

enum { OP_STOP, OP_MOVE, OP_GOTO, OP_SET };

/* ------------------------------------------------------------------ */
/* โครงสร้างข้อมูล                                                     */
/* ------------------------------------------------------------------ */

typedef struct {
	char host[128];
	int port;
	char user[64];
	char pw[64];
	char ptz_path[256];
	int ptz_port;
	char media_path[256];
	int media_port;
	char token[96];
	bool ready;
	unsigned gen;
} target_t;

typedef struct ptz_cam {
	obs_source_t *self;
	obs_source_t *child;
	target_t t;
	bool pad;
	float deadzone, speed, zoom_speed;
	bool inv_pan, inv_tilt;
	/* reconnect */
	bool reconnect;
	int reconnect_sec;
	bool has_url;
	obs_data_t *child_settings;
	DWORD bad_since;
	struct ptz_cam *next;
} ptz_cam_t;

typedef struct {
	void *id;
	char name[96];
	target_t t;
	float deadzone, speed, zoom_speed;
	bool inv_pan, inv_tilt;
} snap_t;

static ptz_cam_t *g_cams = NULL;
static CRITICAL_SECTION g_lock;
static HINTERNET g_session = NULL;
static volatile LONG g_stop = 0;
static HANDLE g_thread = NULL;

static void scopy(char *dst, size_t n, const char *src)
{
	snprintf(dst, n, "%s", src ? src : "");
}

/* เรียกขณะถือ g_lock เท่านั้น */
static void fill_snap(const ptz_cam_t *c, snap_t *s)
{
	s->id = (void *)c;
	scopy(s->name, sizeof(s->name), obs_source_get_name(c->self));
	s->t = c->t;
	s->deadzone = c->deadzone;
	s->speed = c->speed;
	s->zoom_speed = c->zoom_speed;
	s->inv_pan = c->inv_pan;
	s->inv_tilt = c->inv_tilt;
}

/* ------------------------------------------------------------------ */
/* HTTP / SOAP / ONVIF                                                 */
/* ------------------------------------------------------------------ */

static char *http_post(const char *host, int port, const char *path, const char *body, int *status)
{
	wchar_t whost[128], wpath[300];
	HINTERNET conn = NULL, req = NULL;
	char *buf = NULL;
	size_t n = 0, cap = 8192;
	DWORD len = (DWORD)strlen(body);
	DWORD sc = 0, sz = sizeof(sc);
	BOOL ok;

	*status = 0;
	if (!g_session)
		return NULL;
	MultiByteToWideChar(CP_UTF8, 0, host, -1, whost, 128);
	MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, 300);

	conn = WinHttpConnect(g_session, whost, (INTERNET_PORT)port, 0);
	if (!conn)
		return NULL;
	req = WinHttpOpenRequest(conn, L"POST", wpath, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
	if (!req) {
		WinHttpCloseHandle(conn);
		return NULL;
	}

	ok = WinHttpSendRequest(req, L"Content-Type: application/soap+xml; charset=utf-8", (DWORD)-1L, (LPVOID)body,
				len, len, 0);
	if (ok)
		ok = WinHttpReceiveResponse(req, NULL);
	if (ok) {
		WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
				    WINHTTP_HEADER_NAME_BY_INDEX, &sc, &sz, WINHTTP_NO_HEADER_INDEX);
		*status = (int)sc;
		buf = (char *)malloc(cap);
		if (buf) {
			for (;;) {
				DWORD avail = 0, got = 0;
				if (!WinHttpQueryDataAvailable(req, &avail) || avail == 0)
					break;
				if (n + avail + 1 > MAX_RESP)
					break;
				if (n + avail + 1 > cap) {
					char *nb;
					cap = (n + avail + 1) * 2;
					nb = (char *)realloc(buf, cap);
					if (!nb)
						break;
					buf = nb;
				}
				if (!WinHttpReadData(req, buf + n, avail, &got) || got == 0)
					break;
				n += got;
			}
			buf[n] = 0;
		}
	}
	WinHttpCloseHandle(req);
	WinHttpCloseHandle(conn);
	return buf;
}

static void xml_escape(const char *in, char *out, size_t outsz)
{
	size_t o = 0;
	for (; *in && o + 7 < outsz; in++) {
		switch (*in) {
		case '&':
			o += (size_t)snprintf(out + o, outsz - o, "&amp;");
			break;
		case '<':
			o += (size_t)snprintf(out + o, outsz - o, "&lt;");
			break;
		case '>':
			o += (size_t)snprintf(out + o, outsz - o, "&gt;");
			break;
		case '"':
			o += (size_t)snprintf(out + o, outsz - o, "&quot;");
			break;
		default:
			out[o++] = *in;
		}
	}
	out[o] = 0;
}

static void make_security(const char *user, const char *pw, char *out, size_t outsz)
{
	BYTE nonce[16], buf[16 + 20 + 128], hash[20];
	char created[32], nonce64[64], digest64[64], euser[200];
	SYSTEMTIME t;
	size_t pl;
	DWORD sz;
	BCRYPT_ALG_HANDLE alg = NULL;

	if (!user[0]) {
		out[0] = 0;
		return;
	}
	BCryptGenRandom(NULL, nonce, sizeof(nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
	GetSystemTime(&t);
	snprintf(created, sizeof(created), "%04u-%02u-%02uT%02u:%02u:%02uZ", t.wYear, t.wMonth, t.wDay, t.wHour,
		 t.wMinute, t.wSecond);

	pl = strlen(pw);
	if (pl > 128)
		pl = 128;
	memcpy(buf, nonce, 16);
	memcpy(buf + 16, created, 20);
	memcpy(buf + 36, pw, pl);

	memset(hash, 0, sizeof(hash));
	if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, NULL, 0) == 0) {
		BCryptHash(alg, NULL, 0, buf, (ULONG)(36 + pl), hash, 20);
		BCryptCloseAlgorithmProvider(alg, 0);
	}

	sz = sizeof(digest64);
	CryptBinaryToStringA(hash, 20, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, digest64, &sz);
	digest64[sz < sizeof(digest64) ? sz : sizeof(digest64) - 1] = 0;
	sz = sizeof(nonce64);
	CryptBinaryToStringA(nonce, 16, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nonce64, &sz);
	nonce64[sz < sizeof(nonce64) ? sz : sizeof(nonce64) - 1] = 0;

	xml_escape(user, euser, sizeof(euser));
	snprintf(out, outsz,
		 "<s:Header><wsse:Security s:mustUnderstand=\"1\" "
		 "xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\" "
		 "xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\">"
		 "<wsse:UsernameToken><wsse:Username>%s</wsse:Username>"
		 "<wsse:Password Type=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest\">%s</wsse:Password>"
		 "<wsse:Nonce EncodingType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary\">%s</wsse:Nonce>"
		 "<wsu:Created>%s</wsu:Created></wsse:UsernameToken></wsse:Security></s:Header>",
		 euser, digest64, nonce64, created);
}

static char *onvif_call(const target_t *t, int port, const char *path, const char *inner, char *err, size_t errsz)
{
	char sec[1800];
	size_t need;
	char *env, *res;
	int status = 0;

	make_security(t->user, t->pw, sec, sizeof(sec));
	need = strlen(sec) + strlen(inner) + 400;
	env = (char *)malloc(need);
	if (!env) {
		snprintf(err, errsz, "หน่วยความจำไม่พอ");
		return NULL;
	}
	snprintf(env, need,
		 "<?xml version=\"1.0\" encoding=\"utf-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">"
		 "%s<s:Body>%s</s:Body></s:Envelope>",
		 sec, inner);
	res = http_post(t->host, port, path, env, &status);
	free(env);

	if (!res || status != 200) {
		if (status == 0)
			snprintf(err, errsz, "ต่อกล้องไม่ได้ (ตรวจ IP/พอร์ต/เครือข่าย)");
		else if (status == 401)
			snprintf(err, errsz, "ยืนยันตัวตนไม่ผ่าน (user/password ผิด หรือเวลากล้องไม่ตรงกับคอม)");
		else
			snprintf(err, errsz, "กล้องตอบ HTTP %d", status);
		free(res);
		return NULL;
	}
	return res;
}

static void parse_xaddr(const char *xml, const char *tag, int *port, char *path, size_t pathsz)
{
	const char *p = strstr(xml, tag), *e, *h, *slash, *colon;
	char url[300];
	size_t n;

	if (!p)
		return;
	p = strstr(p, "XAddr>");
	if (!p)
		return;
	p += 6;
	e = strchr(p, '<');
	if (!e)
		return;
	n = (size_t)(e - p);
	if (n == 0 || n >= sizeof(url))
		return;
	memcpy(url, p, n);
	url[n] = 0;

	h = strstr(url, "://");
	if (!h)
		return;
	h += 3;
	slash = strchr(h, '/');
	colon = strchr(h, ':');
	if (colon && (!slash || colon < slash))
		*port = atoi(colon + 1);
	else
		*port = 80;
	scopy(path, pathsz, slash ? slash : "/");
}

static bool onvif_resolve(target_t *t, char *err, size_t errsz)
{
	char *r;
	char *p;
	char first[96] = "", chosen[96] = "";

	t->ptz_port = t->port;
	t->media_port = t->port;
	scopy(t->ptz_path, sizeof(t->ptz_path), "/onvif/ptz_service");
	scopy(t->media_path, sizeof(t->media_path), "/onvif/media_service");

	r = onvif_call(t, t->port, "/onvif/device_service",
		       "<GetCapabilities xmlns=\"http://www.onvif.org/ver10/device/wsdl\"><Category>All</Category></GetCapabilities>",
		       err, errsz);
	if (r) {
		parse_xaddr(r, "PTZ>", &t->ptz_port, t->ptz_path, sizeof(t->ptz_path));
		parse_xaddr(r, "Media>", &t->media_port, t->media_path, sizeof(t->media_path));
		free(r);
	}

	r = onvif_call(t, t->media_port, t->media_path, "<GetProfiles xmlns=\"http://www.onvif.org/ver10/media/wsdl\"/>",
		       err, errsz);
	if (!r)
		return false;

	p = r;
	for (;;) {
		char *tk, *te, *end, saved;
		bool has_ptz;

		p = strstr(p, "Profiles ");
		if (!p)
			break;
		end = strstr(p, "Profiles>");
		tk = strstr(p, "token=\"");
		if (!tk || (end && tk > end)) {
			p += 9;
			continue;
		}
		tk += 7;
		te = strchr(tk, '"');
		if (!te)
			break;
		if (te - tk < (ptrdiff_t)sizeof(first)) {
			char tokbuf[96];
			memcpy(tokbuf, tk, (size_t)(te - tk));
			tokbuf[te - tk] = 0;
			if (!first[0])
				scopy(first, sizeof(first), tokbuf);
			if (end) {
				saved = *end;
				*end = 0;
				has_ptz = strstr(p, "PTZConfiguration") != NULL;
				*end = saved;
			} else {
				has_ptz = strstr(p, "PTZConfiguration") != NULL;
			}
			if (has_ptz) {
				scopy(chosen, sizeof(chosen), tokbuf);
				break;
			}
		}
		p = end ? end : te;
	}
	free(r);

	scopy(t->token, sizeof(t->token), chosen[0] ? chosen : first);
	if (!t->token[0]) {
		snprintf(err, errsz, "ไม่พบ ONVIF profile");
		return false;
	}
	t->ready = true;
	return true;
}

static bool ptz_post(const target_t *t, int op, float a, float b, float c, const char *preset, char *err,
		     size_t errsz)
{
	char body[640];
	char *r;

	switch (op) {
	case OP_MOVE:
		snprintf(body, sizeof(body),
			 "<ContinuousMove xmlns=\"http://www.onvif.org/ver20/ptz/wsdl\"><ProfileToken>%s</ProfileToken>"
			 "<Velocity><PanTilt x=\"%.2f\" y=\"%.2f\" xmlns=\"http://www.onvif.org/ver10/schema\"/>"
			 "<Zoom x=\"%.2f\" xmlns=\"http://www.onvif.org/ver10/schema\"/></Velocity></ContinuousMove>",
			 t->token, a, b, c);
		break;
	case OP_GOTO:
		snprintf(body, sizeof(body),
			 "<GotoPreset xmlns=\"http://www.onvif.org/ver20/ptz/wsdl\"><ProfileToken>%s</ProfileToken>"
			 "<PresetToken>%s</PresetToken></GotoPreset>",
			 t->token, preset);
		break;
	case OP_SET:
		snprintf(body, sizeof(body),
			 "<SetPreset xmlns=\"http://www.onvif.org/ver20/ptz/wsdl\"><ProfileToken>%s</ProfileToken>"
			 "<PresetName>Preset%s</PresetName><PresetToken>%s</PresetToken></SetPreset>",
			 t->token, preset, preset);
		break;
	default:
		snprintf(body, sizeof(body),
			 "<Stop xmlns=\"http://www.onvif.org/ver20/ptz/wsdl\"><ProfileToken>%s</ProfileToken>"
			 "<PanTilt>true</PanTilt><Zoom>true</Zoom></Stop>",
			 t->token);
	}
	r = onvif_call(t, t->ptz_port, t->ptz_path, body, err, errsz);
	if (!r)
		return false;
	free(r);
	return true;
}

/* เขียนค่าที่ resolve แล้วกลับเข้า cam (ถ้ายังอยู่และตั้งค่าไม่เปลี่ยน) */
static void writeback(const snap_t *s)
{
	ptz_cam_t *c;
	EnterCriticalSection(&g_lock);
	for (c = g_cams; c; c = c->next) {
		if ((void *)c == s->id && c->t.gen == s->t.gen) {
			scopy(c->t.ptz_path, sizeof(c->t.ptz_path), s->t.ptz_path);
			scopy(c->t.media_path, sizeof(c->t.media_path), s->t.media_path);
			scopy(c->t.token, sizeof(c->t.token), s->t.token);
			c->t.ptz_port = s->t.ptz_port;
			c->t.media_port = s->t.media_port;
			c->t.ready = true;
			break;
		}
	}
	LeaveCriticalSection(&g_lock);
}

static bool cam_op(snap_t *s, int op, float a, float b, float c, const char *preset, char *err, size_t errsz)
{
	if (!s->t.host[0]) {
		snprintf(err, errsz, "ยังไม่ได้ใส่ IP กล้อง");
		return false;
	}
	if (!s->t.ready) {
		if (!onvif_resolve(&s->t, err, errsz))
			return false;
		writeback(s);
		obs_log(LOG_INFO, "[PTZ] %s: เชื่อมต่อ ONVIF สำเร็จ (profile=%s)", s->name, s->t.token);
	}
	return ptz_post(&s->t, op, a, b, c, preset, err, errsz);
}

static void log_throttled(const char *name, const char *msg)
{
	static DWORD last = 0;
	DWORD now = GetTickCount();
	if (now - last < 5000)
		return;
	last = now;
	obs_log(LOG_WARNING, "[PTZ] %s: %s", name, msg);
}

/* ------------------------------------------------------------------ */
/* ปุ่มทดสอบใน Properties                                              */
/* ------------------------------------------------------------------ */

typedef struct {
	snap_t s;
	int mode;
} job_t;

static DWORD WINAPI job_main(LPVOID param)
{
	job_t *j = (job_t *)param;
	char err[200] = "";

	if (j->mode == 0) {
		if (cam_op(&j->s, OP_STOP, 0, 0, 0, NULL, err, sizeof(err)))
			obs_log(LOG_INFO, "[PTZ] %s: ทดสอบสำเร็จ กล้องตอบรับคำสั่ง PTZ", j->s.name);
		else
			obs_log(LOG_WARNING, "[PTZ] %s: ทดสอบไม่ผ่าน: %s", j->s.name, err);
	} else {
		if (cam_op(&j->s, OP_MOVE, -0.3f, 0, 0, NULL, err, sizeof(err))) {
			Sleep(1000);
			cam_op(&j->s, OP_STOP, 0, 0, 0, NULL, err, sizeof(err));
			obs_log(LOG_INFO, "[PTZ] %s: ส่งคำสั่งหมุนซ้ายแล้ว", j->s.name);
		} else {
			obs_log(LOG_WARNING, "[PTZ] %s: หมุนไม่ได้: %s", j->s.name, err);
		}
	}
	bfree(j);
	return 0;
}

static void start_job(ptz_cam_t *cam, int mode)
{
	job_t *j = (job_t *)bzalloc(sizeof(job_t));
	bool found = false;
	ptz_cam_t *p;
	HANDLE h;

	EnterCriticalSection(&g_lock);
	for (p = g_cams; p; p = p->next) {
		if (p == cam) {
			fill_snap(p, &j->s);
			found = true;
			break;
		}
	}
	LeaveCriticalSection(&g_lock);
	if (!found) {
		bfree(j);
		return;
	}
	j->mode = mode;
	h = CreateThread(NULL, 0, job_main, j, 0, NULL);
	if (h)
		CloseHandle(h);
	else
		bfree(j);
}

static void force_reconnect(ptz_cam_t *cam)
{
	ptz_cam_t *p;
	EnterCriticalSection(&g_lock);
	for (p = g_cams; p; p = p->next) {
		if (p == cam) {
			if (p->child && p->child_settings) {
				obs_log(LOG_INFO, "[CAM] %s: Reconnect (สั่งเอง)", obs_source_get_name(p->self));
				obs_source_update(p->child, p->child_settings);
				p->bad_since = 0;
			}
			break;
		}
	}
	LeaveCriticalSection(&g_lock);
}

static bool btn_reconnect(obs_properties_t *props, obs_property_t *prop, void *priv)
{
	UNUSED_PARAMETER(props);
	UNUSED_PARAMETER(prop);
	force_reconnect((ptz_cam_t *)priv);
	return false;
}

static bool btn_test(obs_properties_t *props, obs_property_t *prop, void *priv)
{
	UNUSED_PARAMETER(props);
	UNUSED_PARAMETER(prop);
	start_job((ptz_cam_t *)priv, 0);
	return false;
}

static bool btn_move(obs_properties_t *props, obs_property_t *prop, void *priv)
{
	UNUSED_PARAMETER(props);
	UNUSED_PARAMETER(prop);
	start_job((ptz_cam_t *)priv, 1);
	return false;
}

/* ------------------------------------------------------------------ */
/* Source callbacks                                                    */
/* ------------------------------------------------------------------ */

static const char *ptz_get_name(void *unused)
{
	UNUSED_PARAMETER(unused);
	return "PTZ Camera (RTSP + จอย)";
}

static void ptz_update(void *data, obs_data_t *s)
{
	ptz_cam_t *c = (ptz_cam_t *)data;
	obs_data_t *cs = obs_data_create();
	const char *url = obs_data_get_string(s, "rtsp");
	long long buf = obs_data_get_int(s, "buffer");

	obs_data_set_bool(cs, "is_local_file", false);
	obs_data_set_string(cs, "input", url);
	obs_data_set_string(cs, "input_format", "");
	obs_data_set_int(cs, "buffering_mb", buf > 0 ? buf : 1);
	obs_data_set_bool(cs, "hw_decode", obs_data_get_bool(s, "hw"));
	obs_data_set_bool(cs, "restart_on_activate", false);
	obs_data_set_bool(cs, "close_when_inactive", false);
	obs_data_set_bool(cs, "clear_on_media_end", false);
	{
		char opts[160] = "";
		bool is_rtsp = _strnicmp(url, "rtsp", 4) == 0;
		bool want_rc = obs_data_get_bool(s, "reconnect");
		long long rsec = obs_data_get_int(s, "reconnect_sec");
		if (rsec < 1)
			rsec = 5;
		if (is_rtsp) {
			size_t o = 0;
			if (obs_data_get_bool(s, "tcp"))
				o += (size_t)snprintf(opts + o, sizeof(opts) - o, "rtsp_transport=tcp ");
			/* timeout ของ socket (ไมโครวินาที) ช่วยให้สายหลุด/ภาพค้างถูกตรวจพบ */
			if (want_rc)
				snprintf(opts + o, sizeof(opts) - o, "timeout=%lld", rsec * 1000000LL);
		}
		obs_data_set_string(cs, "ffmpeg_options", opts);
	}
	if (c->child)
		obs_source_update(c->child, cs);

	EnterCriticalSection(&g_lock);
	{
		obs_data_t *old = c->child_settings;
		c->child_settings = cs; /* เก็บไว้ใช้ตอน reconnect (รับช่วงการถือ reference) */
		cs = old;
	}
	c->has_url = url[0] != 0;
	c->reconnect = obs_data_get_bool(s, "reconnect");
	c->reconnect_sec = (int)obs_data_get_int(s, "reconnect_sec");
	if (c->reconnect_sec < 1)
		c->reconnect_sec = 5;
	c->bad_since = 0;
	scopy(c->t.host, sizeof(c->t.host), obs_data_get_string(s, "host"));
	c->t.port = (int)obs_data_get_int(s, "port");
	if (c->t.port <= 0)
		c->t.port = 80;
	scopy(c->t.user, sizeof(c->t.user), obs_data_get_string(s, "user"));
	scopy(c->t.pw, sizeof(c->t.pw), obs_data_get_string(s, "pw"));
	c->t.ready = false;
	c->t.gen++;
	c->pad = obs_data_get_bool(s, "pad");
	c->deadzone = (float)obs_data_get_double(s, "deadzone");
	c->speed = (float)obs_data_get_double(s, "speed");
	c->zoom_speed = (float)obs_data_get_double(s, "zoom_speed");
	c->inv_pan = obs_data_get_bool(s, "inv_pan");
	c->inv_tilt = obs_data_get_bool(s, "inv_tilt");
	LeaveCriticalSection(&g_lock);
	if (cs)
		obs_data_release(cs);
}

static void *ptz_create(obs_data_t *settings, obs_source_t *source)
{
	ptz_cam_t *c = (ptz_cam_t *)bzalloc(sizeof(ptz_cam_t));
	obs_data_t *cs = obs_data_create();
	char name[160];

	c->self = source;
	snprintf(name, sizeof(name), "%s (ptz-internal)", obs_source_get_name(source));
	c->child = obs_source_create_private("ffmpeg_source", name, cs);
	obs_data_release(cs);
	if (c->child) {
		/* เปิดให้ child ทำงานตลอด เพื่อให้ภาพต่อเนื่อง */
		obs_source_inc_showing(c->child);
		obs_source_inc_active(c->child);
	} else {
		obs_log(LOG_ERROR, "สร้าง ffmpeg_source ภายในไม่ได้");
	}

	ptz_update(c, settings);

	EnterCriticalSection(&g_lock);
	c->next = g_cams;
	g_cams = c;
	LeaveCriticalSection(&g_lock);
	return c;
}

static void ptz_destroy(void *data)
{
	ptz_cam_t *c = (ptz_cam_t *)data;
	ptz_cam_t **pp;

	EnterCriticalSection(&g_lock);
	for (pp = &g_cams; *pp; pp = &(*pp)->next) {
		if (*pp == c) {
			*pp = c->next;
			break;
		}
	}
	LeaveCriticalSection(&g_lock);

	if (c->child) {
		obs_source_dec_active(c->child);
		obs_source_dec_showing(c->child);
		obs_source_release(c->child);
	}
	if (c->child_settings)
		obs_data_release(c->child_settings);
	bfree(c);
}

static void ptz_defaults(obs_data_t *s)
{
	obs_data_set_default_int(s, "buffer", 1);
	obs_data_set_default_bool(s, "hw", true);
	obs_data_set_default_bool(s, "tcp", true);
	obs_data_set_default_bool(s, "reconnect", true);
	obs_data_set_default_int(s, "reconnect_sec", 5);
	obs_data_set_default_int(s, "port", 80);
	obs_data_set_default_bool(s, "pad", true);
	obs_data_set_default_double(s, "deadzone", 0.2);
	obs_data_set_default_double(s, "speed", 0.6);
	obs_data_set_default_double(s, "zoom_speed", 0.5);
}

static obs_properties_t *ptz_properties(void *data)
{
	obs_properties_t *p = obs_properties_create();

	obs_properties_add_text(p, "rtsp", "URL วิดีโอ (rtsp://user:pass@ip:554/...)", OBS_TEXT_DEFAULT);
	obs_properties_add_int(p, "buffer", "Network Buffering (MB)", 1, 10, 1);
	obs_properties_add_bool(p, "hw", "ใช้ Hardware Decoding");
	obs_properties_add_bool(p, "tcp", "บังคับ RTSP ผ่าน TCP (เสถียรกว่า)");
	obs_properties_add_bool(p, "reconnect", "เชื่อมต่อใหม่อัตโนมัติเมื่อสัญญาณหลุด");
	obs_properties_add_int(p, "reconnect_sec", "ตั้งเวลา Reconnect (วินาที)", 1, 120, 1);
	obs_properties_add_button2(p, "reconnect_now", "Reconnect ตอนนี้", btn_reconnect, data);

	obs_properties_add_text(p, "host", "IP กล้อง (สำหรับสั่ง PTZ ผ่าน ONVIF)", OBS_TEXT_DEFAULT);
	obs_properties_add_int(p, "port", "พอร์ต ONVIF (80/8000/8899/2020)", 1, 65535, 1);
	obs_properties_add_text(p, "user", "Username กล้อง", OBS_TEXT_DEFAULT);
	obs_properties_add_text(p, "pw", "Password กล้อง", OBS_TEXT_PASSWORD);

	obs_properties_add_bool(p, "pad", "ควบคุมกล้องนี้ด้วยจอยเกม");
	obs_properties_add_float_slider(p, "deadzone", "Deadzone ของจอย", 0.05, 0.6, 0.01);
	obs_properties_add_float_slider(p, "speed", "ความเร็ว Pan/Tilt", 0.05, 1.0, 0.05);
	obs_properties_add_float_slider(p, "zoom_speed", "ความเร็ว Zoom", 0.05, 1.0, 0.05);
	obs_properties_add_bool(p, "inv_pan", "กลับทิศ Pan");
	obs_properties_add_bool(p, "inv_tilt", "กลับทิศ Tilt");

	obs_properties_add_button2(p, "test_conn", "ทดสอบเชื่อมต่อ ONVIF (ดูผลใน Log)", btn_test, data);
	obs_properties_add_button2(p, "test_move", "ทดสอบหมุนซ้าย 1 วินาที", btn_move, data);
	return p;
}

static uint32_t ptz_width(void *data)
{
	ptz_cam_t *c = (ptz_cam_t *)data;
	uint32_t w = c->child ? obs_source_get_width(c->child) : 0;
	return w ? w : 1920;
}

static uint32_t ptz_height(void *data)
{
	ptz_cam_t *c = (ptz_cam_t *)data;
	uint32_t h = c->child ? obs_source_get_height(c->child) : 0;
	return h ? h : 1080;
}

static void ptz_render(void *data, gs_effect_t *effect)
{
	ptz_cam_t *c = (ptz_cam_t *)data;
	UNUSED_PARAMETER(effect);
	if (c->child)
		obs_source_video_render(c->child);
}

static struct obs_source_info ptz_source_info = {
	.id = SOURCE_ID,
	.type = OBS_SOURCE_TYPE_INPUT,
	.output_flags = OBS_SOURCE_VIDEO,
	.get_name = ptz_get_name,
	.create = ptz_create,
	.destroy = ptz_destroy,
	.update = ptz_update,
	.get_defaults = ptz_defaults,
	.get_properties = ptz_properties,
	.get_width = ptz_width,
	.get_height = ptz_height,
	.video_render = ptz_render,
	.icon_type = OBS_ICON_TYPE_CAMERA,
};

/* ------------------------------------------------------------------ */
/* Gamepad thread (XInput)                                             */
/* ------------------------------------------------------------------ */

/* เลือกกล้องที่ควบคุมอยู่ step = 0 คงเดิม, +1/-1 สลับ */
static bool pick_cam(void **cur_id, int step, snap_t *out)
{
	ptz_cam_t *list[32];
	ptz_cam_t *c;
	int n = 0, idx = -1, i;

	EnterCriticalSection(&g_lock);
	for (c = g_cams; c && n < 32; c = c->next)
		if (c->pad && c->t.host[0])
			list[n++] = c;
	if (n == 0) {
		LeaveCriticalSection(&g_lock);
		*cur_id = NULL;
		return false;
	}
	for (i = 0; i < n; i++)
		if ((void *)list[i] == *cur_id)
			idx = i;
	if (idx < 0)
		idx = 0;
	else if (step)
		idx = (idx + step + n) % n;
	*cur_id = (void *)list[idx];
	fill_snap(list[idx], out);
	LeaveCriticalSection(&g_lock);
	return true;
}

static float shape(float v, float dz)
{
	float a = fabsf(v), s;
	if (a < dz)
		return 0.0f;
	s = powf((a - dz) / (1.0f - dz), 1.5f);
	return v < 0 ? -s : s;
}

static float axis(SHORT v)
{
	float f = (float)v / 32767.0f;
	return f < -1.0f ? -1.0f : f;
}

static float quant(float v)
{
	return roundf(v * 10.0f) / 10.0f;
}

/* ตรวจสถานะสตรีม ถ้าหลุดนานเกินเวลาที่ตั้ง ให้เชื่อมต่อใหม่ */
static void watchdog(void)
{
	DWORD now = GetTickCount();
	ptz_cam_t *c;

	EnterCriticalSection(&g_lock);
	for (c = g_cams; c; c = c->next) {
		enum obs_media_state st;
		bool bad, pending;
		DWORD need;

		if (!c->child || !c->child_settings || !c->reconnect || !c->has_url) {
			c->bad_since = 0;
			continue;
		}
		st = obs_source_media_get_state(c->child);
		bad = st == OBS_MEDIA_STATE_STOPPED || st == OBS_MEDIA_STATE_ENDED || st == OBS_MEDIA_STATE_ERROR ||
		      st == OBS_MEDIA_STATE_NONE;
		pending = st == OBS_MEDIA_STATE_OPENING || st == OBS_MEDIA_STATE_BUFFERING;
		if (!bad && !pending) {
			c->bad_since = 0;
			continue;
		}
		if (!c->bad_since) {
			c->bad_since = now ? now : 1;
			continue;
		}
		need = (DWORD)c->reconnect_sec * 1000u * (pending ? 3u : 1u);
		if (now - c->bad_since >= need) {
			obs_log(LOG_INFO, "[CAM] %s: สัญญาณหลุด กำลัง Reconnect", obs_source_get_name(c->self));
			obs_source_update(c->child, c->child_settings);
			c->bad_since = now;
		}
	}
	LeaveCriticalSection(&g_lock);
}

/* ปรับความเร็วด้วยปุ่มลูกศรบนจอย และบันทึกลงการตั้งค่าของ source */
static void adjust_speed(void *id, bool zoom, float delta, char *name, size_t namesz, float *out)
{
	ptz_cam_t *c;
	EnterCriticalSection(&g_lock);
	for (c = g_cams; c; c = c->next) {
		if ((void *)c == id) {
			float *v = zoom ? &c->zoom_speed : &c->speed;
			obs_data_t *st;
			*v += delta;
			if (*v < 0.05f)
				*v = 0.05f;
			if (*v > 1.0f)
				*v = 1.0f;
			*out = *v;
			scopy(name, namesz, obs_source_get_name(c->self));
			st = obs_source_get_settings(c->self);
			if (st) {
				obs_data_set_double(st, zoom ? "zoom_speed" : "speed", (double)*v);
				obs_data_release(st);
			}
			break;
		}
	}
	LeaveCriticalSection(&g_lock);
}

static DWORD WINAPI pad_main(LPVOID unused)
{
	DWORD idx = (DWORD)-1, last_scan = 0, last_send = 0, last_wd = 0;
	WORD prev = 0;
	float last[3] = {0, 0, 0};
	void *cur = NULL;
	static const struct {
		WORD mask;
		const char *tok;
	} presets[4] = {{XINPUT_GAMEPAD_A, "1"}, {XINPUT_GAMEPAD_B, "2"}, {XINPUT_GAMEPAD_X, "3"},
			{XINPUT_GAMEPAD_Y, "4"}};

	UNUSED_PARAMETER(unused);

	while (!g_stop) {
		XINPUT_STATE st;
		bool have = false;
		DWORD now = GetTickCount();
		snap_t s;

		if (now - last_wd >= 250) {
			last_wd = now;
			watchdog();
		}

		if (idx != (DWORD)-1) {
			if (XInputGetState(idx, &st) == ERROR_SUCCESS) {
				have = true;
			} else {
				idx = (DWORD)-1;
				obs_log(LOG_INFO, "[PAD] จอยถูกถอด");
			}
		}
		if (!have && now - last_scan > 1000) {
			DWORD i;
			last_scan = now;
			for (i = 0; i < 4; i++) {
				if (XInputGetState(i, &st) == ERROR_SUCCESS) {
					idx = i;
					have = true;
					obs_log(LOG_INFO, "[PAD] เชื่อมต่อจอยหมายเลข %lu", (unsigned long)i);
					break;
				}
			}
		}

		if (have && pick_cam(&cur, 0, &s)) {
			WORD b = st.Gamepad.wButtons;
			WORD pressed = (WORD)(b & (WORD)~prev);
			char err[200];
			float pan, tilt, zoom, cmd[3];
			bool moving, changed;
			int k;
			prev = b;

			if (pressed & (XINPUT_GAMEPAD_LEFT_SHOULDER | XINPUT_GAMEPAD_RIGHT_SHOULDER)) {
				int step = (pressed & XINPUT_GAMEPAD_RIGHT_SHOULDER) ? 1 : -1;
				cam_op(&s, OP_STOP, 0, 0, 0, NULL, err, sizeof(err));
				pick_cam(&cur, step, &s);
				obs_log(LOG_INFO, "[PAD] ควบคุมกล้อง: %s", s.name);
				last[0] = last[1] = last[2] = 0;
			}

			for (k = 0; k < 4; k++) {
				if (pressed & presets[k].mask) {
					bool save = (b & XINPUT_GAMEPAD_BACK) != 0;
					if (cam_op(&s, save ? OP_SET : OP_GOTO, 0, 0, 0, presets[k].tok, err,
						   sizeof(err))) {
						if (save)
							obs_log(LOG_INFO, "[PTZ] %s: บันทึก preset %s", s.name,
								presets[k].tok);
					} else {
						log_throttled(s.name, err);
					}
				}
			}

			if (pressed & (XINPUT_GAMEPAD_DPAD_UP | XINPUT_GAMEPAD_DPAD_DOWN | XINPUT_GAMEPAD_DPAD_LEFT |
				       XINPUT_GAMEPAD_DPAD_RIGHT)) {
				bool zoom = (pressed & (XINPUT_GAMEPAD_DPAD_LEFT | XINPUT_GAMEPAD_DPAD_RIGHT)) != 0;
				float delta = (pressed & (XINPUT_GAMEPAD_DPAD_UP | XINPUT_GAMEPAD_DPAD_RIGHT)) ? 0.1f : -0.1f;
				char nm[96];
				float nv = 0;
				adjust_speed(cur, zoom, delta, nm, sizeof(nm), &nv);
				s.speed = zoom ? s.speed : nv;
				s.zoom_speed = zoom ? nv : s.zoom_speed;
				obs_log(LOG_INFO, "[PAD] %s: ความเร็ว %s = %.1f", nm, zoom ? "Zoom" : "Pan/Tilt", nv);
			}

			if (pressed & XINPUT_GAMEPAD_START) {
				cam_op(&s, OP_STOP, 0, 0, 0, NULL, err, sizeof(err));
				last[0] = last[1] = last[2] = 0;
			}

			pan = shape(axis(st.Gamepad.sThumbLX), s.deadzone) * s.speed;
			tilt = shape(axis(st.Gamepad.sThumbLY), s.deadzone) * s.speed;
			zoom = shape(axis(st.Gamepad.sThumbRY), s.deadzone) * s.zoom_speed;
			if (s.inv_pan)
				pan = -pan;
			if (s.inv_tilt)
				tilt = -tilt;
			cmd[0] = quant(pan);
			cmd[1] = quant(tilt);
			cmd[2] = quant(zoom);
			moving = cmd[0] != 0 || cmd[1] != 0 || cmd[2] != 0;
			changed = cmd[0] != last[0] || cmd[1] != last[1] || cmd[2] != last[2];

			if (changed || (moving && now - last_send > 2000)) {
				bool was_moving = last[0] != 0 || last[1] != 0 || last[2] != 0;
				bool ok = true;
				if (moving)
					ok = cam_op(&s, OP_MOVE, cmd[0], cmd[1], cmd[2], NULL, err, sizeof(err));
				else if (was_moving)
					ok = cam_op(&s, OP_STOP, 0, 0, 0, NULL, err, sizeof(err));
				if (!ok)
					log_throttled(s.name, err);
				last[0] = cmd[0];
				last[1] = cmd[1];
				last[2] = cmd[2];
				last_send = now;
			}
		}
		Sleep(30);
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Module                                                              */
/* ------------------------------------------------------------------ */

bool obs_module_load(void)
{
	InitializeCriticalSection(&g_lock);
	g_session = WinHttpOpen(L"OBS-PTZ-Camera/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
				WINHTTP_NO_PROXY_BYPASS, 0);
	if (g_session)
		WinHttpSetTimeouts(g_session, 2000, 2000, 3000, 3000);

	obs_register_source(&ptz_source_info);

	g_stop = 0;
	g_thread = CreateThread(NULL, 0, pad_main, NULL, 0, NULL);

	obs_log(LOG_INFO, "plugin loaded successfully (version %s)", PLUGIN_VERSION);
	return true;
}

void obs_module_unload(void)
{
	InterlockedExchange(&g_stop, 1);
	if (g_thread) {
		WaitForSingleObject(g_thread, 4000);
		CloseHandle(g_thread);
		g_thread = NULL;
	}
	if (g_session) {
		WinHttpCloseHandle(g_session);
		g_session = NULL;
	}
	DeleteCriticalSection(&g_lock);
	obs_log(LOG_INFO, "plugin unloaded");
}

#endif /* _WIN32 */

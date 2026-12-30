#include "llama_engine.h"

#include "llama.h"
#include "common.h"
#include "chat.h"
#include "sampling.h"
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <sstream>
#include <string>
#include <vector>

using json = nlohmann::json;

struct LlmEngine {
    llama_model *model = nullptr;
    llama_context *ctx = nullptr;
    const llama_vocab *vocab = nullptr;
    common_chat_templates_ptr tmpls;

    std::string model_path;
    std::string model_name;
    std::string info_text;
    int n_ctx = 16384;
    int n_batch = 512;
    int n_threads = 4;
    int enable_thinking_default = 1;
    uint64_t tool_call_seq = 1;
};

static char *dup_str(const std::string &s) {
    char *p = (char *)malloc(s.size() + 1);
    if (p) {
        memcpy(p, s.data(), s.size());
        p[s.size()] = '\0';
    }
    return p;
}

static std::string trim_right_ws(const std::string &s) {
    size_t end = s.size();
    while (end > 0 && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n'))
        --end;
    return s.substr(0, end);
}

static std::string trim_ws(const std::string &s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n'))
        ++start;
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n'))
        --end;
    return s.substr(start, end - start);
}

static std::string basename_no_ext(const std::string &path) {
    size_t slash = path.find_last_of('/');
    std::string base = (slash == std::string::npos) ? path : path.substr(slash + 1);
    size_t dot = base.rfind(".gguf");
    if (dot != std::string::npos && dot == base.size() - 5)
        base = base.substr(0, dot);
    return base;
}

static std::string get_meta_str(const llama_model *model, const char *key) {
    char buf[512];
    int32_t n = llama_model_meta_val_str(model, key, buf, sizeof(buf));
    if (n > 0)
        return std::string(buf, std::min<size_t>(n, sizeof(buf) - 1));
    return "";
}

/*
 * Parse the markdown tools file (limbo-llmfs format):
 *   # toolname
 *   description lines...
 *   ```json
 *   {"type":"object", ...}
 *   ```
 */
static bool parse_tools_md(const std::string &md, std::vector<common_chat_tool> &out, std::string &err) {
    if (md.empty())
        return true;

    std::istringstream iss(md);
    std::string ln;
    std::string name;
    std::string desc;
    std::string params;
    bool infence = false;
    int lineno = 0;

    auto emit = [&](int line) -> bool {
        if (name.empty())
            return true;
        std::string d = trim_right_ws(desc);
        std::string p = trim_ws(params);
        if (p.empty()) {
            p = "{\"type\":\"object\",\"properties\":{}}";
        } else {
            try {
                auto parsed = json::parse(p);
                p = parsed.dump();
            } catch (const std::exception &e) {
                err = "line " + std::to_string(line) + ": tool " + name + ": bad json: " + e.what();
                return false;
            }
        }
        common_chat_tool tool;
        tool.name = name;
        tool.description = d;
        tool.parameters = p;
        out.push_back(std::move(tool));
        return true;
    };

    while (std::getline(iss, ln)) {
        lineno++;
        if (!ln.empty() && ln.back() == '\r')
            ln.pop_back();
        if (infence) {
            if (ln.size() >= 3 && ln.compare(0, 3, "```") == 0) {
                infence = false;
                continue;
            }
            params += ln + "\n";
            continue;
        }
        if (ln.size() >= 2 && ln.compare(0, 2, "# ") == 0) {
            if (!emit(lineno))
                return false;
            name = trim_right_ws(ln.substr(2));
            desc.clear();
            params.clear();
            continue;
        }
        if (ln.size() >= 3 && ln.compare(0, 3, "```") == 0) {
            infence = true;
            continue;
        }
        if (!name.empty()) {
            if (!desc.empty())
                desc += "\n";
            desc += ln;
        }
    }
    if (!emit(lineno))
        return false;
    return true;
}

static std::vector<llama_token> tokenize_chat_prompt(const llama_vocab *vocab, const common_chat_prompt &prompt) {
    std::vector<llama_token> tokens;
    bool add_bos = llama_vocab_get_add_bos(vocab);
    bool first = true;
    for (const auto &part : prompt.parts) {
        if (part.text.empty())
            continue;
        bool parse_special = !part.is_input();
        auto part_toks = common_tokenize(vocab, part.text, first && add_bos, parse_special);
        if (first && add_bos && part_toks.size() >= 2 &&
            part_toks[0] == llama_vocab_bos(vocab) &&
            part_toks[1] == llama_vocab_bos(vocab)) {
            part_toks.erase(part_toks.begin());
        }
        first = false;
        tokens.insert(tokens.end(), part_toks.begin(), part_toks.end());
    }
    return tokens;
}

static bool has_stop_suffix(const std::string &text, const std::vector<std::string> &stops, size_t &stop_pos) {
    for (const auto &s : stops) {
        if (s.empty() || text.size() < s.size())
            continue;
        if (text.compare(text.size() - s.size(), s.size(), s) == 0) {
            stop_pos = text.size() - s.size();
            return true;
        }
    }
    return false;
}

static void set_error_result(LlmGenResult *out, const std::string &err) {
    out->content = dup_str("");
    out->tool_calls_json = dup_str("");
    out->finish_reason = dup_str("error");
    out->error = dup_str(err);
    out->prompt_tokens = 0;
    out->completion_tokens = 0;
}

static void run_session_generation(LlmEngine *eng,
                                   common_chat_templates_inputs &inputs,
                                   const LlmGenParams *params,
                                   LlmGenResult *out) {
    memset(out, 0, sizeof(*out));

    const int n_ctx = eng->n_ctx;
    const int reserve_gen = (params->max_tokens > 0) ? std::min(params->max_tokens, n_ctx / 2) : 256;
    const int max_prompt_tokens = std::max(128, n_ctx - reserve_gen);

    std::unique_ptr<common_chat_session> session;
    std::vector<llama_token> prompt_tokens;

    try {
        for (;;) {
            session = std::make_unique<common_chat_session>(eng->tmpls.get(), eng->vocab, inputs);
            prompt_tokens = tokenize_chat_prompt(eng->vocab, session->prompt());
            if ((int)prompt_tokens.size() <= max_prompt_tokens)
                break;

            if (!params->transform) {
                set_error_result(out, "prompt exceeds context length (" +
                                          std::to_string(prompt_tokens.size()) + " > " +
                                          std::to_string(max_prompt_tokens) + ")");
                return;
            }

            /* Middle-out: drop a middle non-system message if possible */
            size_t first_non_sys = 0;
            while (first_non_sys < inputs.messages.size() && inputs.messages[first_non_sys].role == "system")
                first_non_sys++;
            if (inputs.messages.size() - first_non_sys <= 1) {
                /* Cannot drop any more messages; truncate left if still over n_ctx - 64 */
                if ((int)prompt_tokens.size() > n_ctx - 64) {
                    prompt_tokens.erase(prompt_tokens.begin(),
                                        prompt_tokens.begin() + ((int)prompt_tokens.size() - (n_ctx - 64)));
                }
                break;
            }
            size_t drop_idx = first_non_sys + (inputs.messages.size() - first_non_sys) / 2;
            if (drop_idx >= inputs.messages.size() - 1)
                drop_idx = first_non_sys;
            inputs.messages.erase(inputs.messages.begin() + drop_idx);
        }
    } catch (const std::exception &e) {
        set_error_result(out, std::string("chat template error: ") + e.what());
        return;
    }

    if (prompt_tokens.empty()) {
        set_error_result(out, "empty prompt");
        return;
    }

    llama_memory_clear(llama_get_memory(eng->ctx), true);

    /* Decode prompt in n_batch chunks */
    const int total_prompt = (int)prompt_tokens.size();
    for (int i = 0; i < total_prompt; i += eng->n_batch) {
        int chunk = std::min(eng->n_batch, total_prompt - i);
        llama_batch batch = llama_batch_get_one(prompt_tokens.data() + i, chunk);
        if (llama_decode(eng->ctx, batch) != 0) {
            set_error_result(out, "llama_decode failed during prompt evaluation");
            return;
        }
    }

    /* Build sampler chain using llama.cpp's common_sampler (supports lazy tool grammars) */
    common_params_sampling sparams;
    sparams.temp = params->temp;
    sparams.top_p = (params->top_p > 0.0f && params->top_p <= 1.0f) ? params->top_p : 0.95f;
    sparams.seed = (params->seed >= 0) ? (uint32_t)params->seed : (uint32_t)LLAMA_DEFAULT_SEED;
    session->apply_sampling(sparams);

    common_sampler *smpl = common_sampler_init(eng->model, sparams);
    if (!smpl) {
        set_error_result(out, "failed to initialize sampler");
        return;
    }

    int max_gen = (params->max_tokens > 0) ? params->max_tokens : (n_ctx - total_prompt - 1);
    if (max_gen > n_ctx - total_prompt - 1)
        max_gen = n_ctx - total_prompt - 1;
    if (max_gen < 1)
        max_gen = 1;

    common_chat_input gen_input;
    bool hit_length = false;
    int generated = 0;

    for (int step = 0; step < max_gen; ++step) {
        llama_token tok = common_sampler_sample(smpl, eng->ctx, -1);
        common_sampler_accept(smpl, tok, true);

        if (llama_vocab_is_eog(eng->vocab, tok)) {
            break;
        }

        std::string piece = common_token_to_piece(eng->vocab, tok, /*special=*/true);
        gen_input.append(piece, tok);
        generated++;

        size_t stop_pos = 0;
        if (has_stop_suffix(gen_input.text, session->additional_stops(), stop_pos)) {
            gen_input.truncate(stop_pos);
            break;
        }

        if (step + 1 >= max_gen) {
            hit_length = true;
            break;
        }

        llama_batch batch = llama_batch_get_one(&tok, 1);
        if (llama_decode(eng->ctx, batch) != 0) {
            hit_length = true;
            break;
        }
    }

    common_sampler_free(smpl);

    common_chat_msg parsed;
    try {
        parsed = session->finish(gen_input);
    } catch (const std::exception &) {
        parsed.role = "assistant";
        parsed.content = gen_input.text;
    }

    /* Trim leading whitespace left after </think> separation */
    std::string content = parsed.content;
    if (!parsed.reasoning_content.empty()) {
        size_t p = 0;
        while (p < content.size() && (content[p] == '\n' || content[p] == '\r'))
            ++p;
        content = content.substr(p);
    }

    std::string tool_calls_str;
    std::string finish_reason = hit_length ? "length" : "stop";

    if (!parsed.tool_calls.empty()) {
        json arr = json::array();
        for (const auto &tc : parsed.tool_calls) {
            std::string cid = tc.id;
            if (cid.empty())
                cid = "call_" + std::to_string(eng->tool_call_seq++);
            arr.push_back({
                {"id", cid},
                {"type", "function"},
                {"function", {
                    {"name", tc.name},
                    {"arguments", tc.arguments}
                }}
            });
        }
        tool_calls_str = arr.dump();
        finish_reason = "tool_calls";
    }

    out->content = dup_str(content);
    out->tool_calls_json = dup_str(tool_calls_str);
    out->finish_reason = dup_str(finish_reason);
    out->error = nullptr;
    out->prompt_tokens = total_prompt;
    out->completion_tokens = generated;
}

extern "C" {

LlmEngine *llm_engine_init(const char *model_path,
                           const char *model_name_override,
                           const char *chat_template_override,
                           int n_ctx,
                           int n_threads,
                           int enable_thinking_default) {
    llama_backend_init();

    LlmEngine *eng = new LlmEngine();
    eng->model_path = model_path ? model_path : "";
    eng->n_ctx = (n_ctx > 0) ? n_ctx : 16384;
    eng->n_threads = (n_threads > 0) ? n_threads : 4;
    eng->enable_thinking_default = enable_thinking_default ? 1 : 0;

    llama_model_params mparams = llama_model_default_params();
    eng->model = llama_model_load_from_file(model_path, mparams);
    if (!eng->model) {
        delete eng;
        return nullptr;
    }

    eng->vocab = llama_model_get_vocab(eng->model);

    llama_context_params cparams = llama_context_default_params();
    cparams.n_ctx = eng->n_ctx;
    cparams.n_batch = eng->n_batch;
    cparams.n_threads = eng->n_threads;
    cparams.n_threads_batch = eng->n_threads;

    eng->ctx = llama_init_from_model(eng->model, cparams);
    if (!eng->ctx) {
        llama_model_free(eng->model);
        delete eng;
        return nullptr;
    }

    eng->n_ctx = (int)llama_n_ctx(eng->ctx);
    std::string tmpl_override = chat_template_override ? chat_template_override : "";
    eng->tmpls = common_chat_templates_init(eng->model, tmpl_override);

    if (model_name_override && model_name_override[0]) {
        eng->model_name = model_name_override;
    } else {
        std::string gname = get_meta_str(eng->model, "general.name");
        eng->model_name = gname.empty() ? basename_no_ext(eng->model_path) : gname;
    }

    std::string tok = get_meta_str(eng->model, "tokenizer.ggml.model");
    if (tok.empty())
        tok = get_meta_str(eng->model, "general.architecture");

    std::ostringstream oss;
    oss << "model: " << eng->model_name << "\n"
        << "name: " << eng->model_name << "\n"
        << "context_length: " << eng->n_ctx << "\n"
        << "max_completion_tokens: " << eng->n_ctx << "\n"
        << "pricing_prompt: 0\n"
        << "pricing_completion: 0\n"
        << "modality: text->text\n";
    if (!tok.empty())
        oss << "tokenizer: " << tok << "\n";
    eng->info_text = oss.str();

    return eng;
}

void llm_engine_free(LlmEngine *eng) {
    if (!eng)
        return;
    eng->tmpls.reset();
    if (eng->ctx)
        llama_free(eng->ctx);
    if (eng->model)
        llama_model_free(eng->model);
    delete eng;
    llama_backend_free();
}

const char *llm_engine_info(LlmEngine *eng) {
    return eng ? eng->info_text.c_str() : "";
}

const char *llm_engine_model_name(LlmEngine *eng) {
    return eng ? eng->model_name.c_str() : "";
}

int llm_engine_ctx_size(LlmEngine *eng) {
    return eng ? eng->n_ctx : 0;
}

int llm_engine_default_thinking(LlmEngine *eng) {
    return eng ? eng->enable_thinking_default : 1;
}

void llm_engine_generate_raw(LlmEngine *eng,
                             const char *prompt,
                             const LlmGenParams *params,
                             LlmGenResult *out) {
    if (!prompt || !prompt[0]) {
        set_error_result(out, "no prompt");
        return;
    }
    common_chat_templates_inputs inputs;
    inputs.use_jinja = true;
    inputs.add_generation_prompt = true;
    inputs.enable_thinking = params->enable_thinking != 0;
    inputs.reasoning_format = COMMON_REASONING_FORMAT_AUTO;

    common_chat_msg m;
    m.role = "user";
    m.content = prompt;
    inputs.messages.push_back(std::move(m));

    run_session_generation(eng, inputs, params, out);
}

void llm_engine_generate_chat(LlmEngine *eng,
                              const char *system_prompt,
                              const char *tools_md,
                              const LlmMessage *msgs,
                              int n_msgs,
                              const LlmGenParams *params,
                              LlmGenResult *out) {
    common_chat_templates_inputs inputs;
    inputs.use_jinja = true;
    inputs.add_generation_prompt = true;
    inputs.enable_thinking = params->enable_thinking != 0;
    inputs.reasoning_format = COMMON_REASONING_FORMAT_AUTO;

    if (system_prompt && system_prompt[0]) {
        common_chat_msg sm;
        sm.role = "system";
        sm.content = system_prompt;
        inputs.messages.push_back(std::move(sm));
    }

    /* Map tool_call_id -> function name for tool response turns */
    std::map<std::string, std::string> id_to_name;

    for (int i = 0; i < n_msgs; ++i) {
        const LlmMessage &in = msgs[i];
        if (!in.role || !in.role[0])
            continue;

        common_chat_msg m;
        std::string role = in.role;
        if (role == "developer")
            role = "system";
        m.role = role;
        if (in.content)
            m.content = in.content;
        if (in.name && in.name[0])
            m.tool_name = in.name;
        if (in.tool_call_id && in.tool_call_id[0]) {
            m.tool_call_id = in.tool_call_id;
            if (m.tool_name.empty()) {
                auto it = id_to_name.find(m.tool_call_id);
                if (it != id_to_name.end())
                    m.tool_name = it->second;
            }
        }
        if (role == "assistant" && in.tool_calls_json && in.tool_calls_json[0]) {
            try {
                auto arr = json::parse(in.tool_calls_json);
                if (arr.is_array()) {
                    for (const auto &item : arr) {
                        common_chat_tool_call tc;
                        if (item.contains("id") && item["id"].is_string())
                            tc.id = item["id"].get<std::string>();
                        if (item.contains("function") && item["function"].is_object()) {
                            const auto &fn = item["function"];
                            if (fn.contains("name") && fn["name"].is_string())
                                tc.name = fn["name"].get<std::string>();
                            if (fn.contains("arguments")) {
                                if (fn["arguments"].is_string())
                                    tc.arguments = fn["arguments"].get<std::string>();
                                else
                                    tc.arguments = fn["arguments"].dump();
                            }
                        }
                        if (!tc.id.empty() && !tc.name.empty())
                            id_to_name[tc.id] = tc.name;
                        m.tool_calls.push_back(std::move(tc));
                    }
                }
            } catch (const std::exception &) {
                /* Ignore malformed stored tool_calls */
            }
        }
        inputs.messages.push_back(std::move(m));
    }

    if (inputs.messages.empty()) {
        set_error_result(out, "no messages");
        return;
    }

    if (tools_md && tools_md[0]) {
        std::string terr;
        if (!parse_tools_md(tools_md, inputs.tools, terr)) {
            set_error_result(out, "tools: " + terr);
            return;
        }
    }

    if (params->tool_choice && params->tool_choice[0]) {
        std::string tc = params->tool_choice;
        if (tc == "auto") {
            inputs.tool_choice = COMMON_CHAT_TOOL_CHOICE_AUTO;
        } else if (tc == "none") {
            inputs.tool_choice = COMMON_CHAT_TOOL_CHOICE_NONE;
        } else if (tc == "required") {
            inputs.tool_choice = COMMON_CHAT_TOOL_CHOICE_REQUIRED;
        } else {
            inputs.tool_choice.mode = COMMON_CHAT_TOOL_CHOICE_REQUIRED;
            inputs.tool_choice.allowed.push_back(tc);
        }
    }

    run_session_generation(eng, inputs, params, out);
}

void llm_gen_result_free(LlmGenResult *res) {
    if (!res)
        return;
    free(res->content);
    free(res->tool_calls_json);
    free(res->finish_reason);
    free(res->error);
    memset(res, 0, sizeof(*res));
}

} /* extern "C" */

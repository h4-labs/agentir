package leakcheck

import "strings"

// asciiAC is a compact, zero-dependency Aho-Corasick automaton over ASCII-lowercased
// bytes that simultaneously gates DefaultRules and CommunityRules in a single pass
// with zero heap allocations on clean transcript lines.
type asciiAC struct {
	next   [][256]int32
	fail   []int32
	defOut [][]int
	comOut [][]int
	always []int // community rule indices with no keywords (evaluated unconditionally)
}

var (
	defaultTriggers = [][]string{
		{"sk-ant-"},
		{"sk-proj-", "sk-svcacct-", "sk-admin-"},
		{"sk-or-v1-"},
		{"gsk_"},
		{"fw_"},
		{"sk-"},
		{"akia", "asia"},
		{"github_pat_"},
		{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
		{"glpat-"},
		{"aiza"},
		{"hf_"},
		{"sk_live_", "rk_live_"},
		{"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"},
		{"npm_"},
		{"pypi-"},
		{"sg."},
		{"private key-----"},
		{"eyj"},
		{"xai-"},
		{"cfat_"},
		{"cfut_"},
		{"sbp_"},
		{"sb_secret_"},
		{"vcp_"},
		{"r8_"},
		{"pcsk_"},
		{"tvly-"},
		{"csk-"},
		{"tgp_v1_"},
		{"wandb_v1_"},
		{"napi_"},
		{"pa-"},
	}
	rulePrefilter = buildRulePrefilter()
)

func asciiLowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func buildRulePrefilter() *asciiAC {
	ac := &asciiAC{
		next:   make([][256]int32, 1),
		fail:   make([]int32, 1),
		defOut: make([][]int, 1),
		comOut: make([][]int, 1),
	}
	addWord := func(word string, isDefault bool, ruleIdx int) {
		lw := strings.ToLower(word)
		if lw == "" {
			return
		}
		state := int32(0)
		for i := 0; i < len(lw); i++ {
			b := asciiLowerByte(lw[i])
			nxt := ac.next[state][b]
			if nxt == 0 {
				nxt = int32(len(ac.next))
				ac.next[state][b] = nxt
				ac.next = append(ac.next, [256]int32{})
				ac.fail = append(ac.fail, 0)
				ac.defOut = append(ac.defOut, nil)
				ac.comOut = append(ac.comOut, nil)
			}
			state = nxt
		}
		if isDefault {
			ac.defOut[state] = append(ac.defOut[state], ruleIdx)
		} else {
			ac.comOut[state] = append(ac.comOut[state], ruleIdx)
		}
	}

	for i := range DefaultRules {
		if i < len(defaultTriggers) {
			for _, trig := range defaultTriggers[i] {
				addWord(trig, true, i)
			}
		}
	}
	for i, r := range CommunityRules {
		if len(r.Keywords) == 0 {
			ac.always = append(ac.always, i)
			continue
		}
		for _, kw := range r.Keywords {
			addWord(kw, false, i)
		}
	}

	// BFS to populate failure links and propagate output slices.
	queue := make([]int32, 0, len(ac.next))
	for b := 0; b < 256; b++ {
		if nxt := ac.next[0][b]; nxt != 0 {
			queue = append(queue, nxt)
		}
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		fu := ac.fail[u]
		if len(ac.defOut[fu]) > 0 {
			ac.defOut[u] = appendUniqueInts(ac.defOut[u], ac.defOut[fu])
		}
		if len(ac.comOut[fu]) > 0 {
			ac.comOut[u] = appendUniqueInts(ac.comOut[u], ac.comOut[fu])
		}
		for b := 0; b < 256; b++ {
			v := ac.next[u][b]
			if v == 0 {
				ac.next[u][b] = ac.next[fu][b]
				continue
			}
			ac.fail[v] = ac.next[fu][b]
			queue = append(queue, v)
		}
	}
	return ac
}

func appendUniqueInts(dst, src []int) []int {
	for _, x := range src {
		found := false
		for _, y := range dst {
			if x == y {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, x)
		}
	}
	return dst
}

// matchRules returns candidate DefaultRules and CommunityRules indices whose
// trigger/keyword substring appears anywhere in text (ASCII case-insensitive).
// Fast path uses fixed stack arrays so clean lines perform zero heap allocations.
func (ac *asciiAC) matchRules(text string) (defHits, comHits []int) {
	var defSeen uint64 // len(DefaultRules) == 28 < 64
	var comSeen [4]uint64
	state := int32(0)
	for i := 0; i < len(text); i++ {
		state = ac.next[state][asciiLowerByte(text[i])]
		if len(ac.defOut[state]) > 0 {
			for _, idx := range ac.defOut[state] {
				if idx < 64 {
					bit := uint64(1) << uint(idx)
					if defSeen&bit == 0 {
						defSeen |= bit
						defHits = append(defHits, idx)
					}
				} else {
					defHits = appendUniqueInts(defHits, []int{idx})
				}
			}
		}
		if len(ac.comOut[state]) > 0 {
			for _, idx := range ac.comOut[state] {
				word := idx / 64
				if word < len(comSeen) {
					bit := uint64(1) << uint(idx%64)
					if comSeen[word]&bit == 0 {
						comSeen[word] |= bit
						comHits = append(comHits, idx)
					}
				} else {
					comHits = appendUniqueInts(comHits, []int{idx})
				}
			}
		}
	}
	if len(ac.always) > 0 {
		for _, idx := range ac.always {
			comHits = appendUniqueInts(comHits, []int{idx})
		}
	}
	return defHits, comHits
}

package matching

import (
	"github.com/dlclark/regexp2/v2"
	"github.com/trustelem/zxcvbn/match"
	"github.com/trustelem/zxcvbn/scoring"
)

type repeatMatch struct{}

var greedy = regexp2.MustCompile(`(.+)\1+`, regexp2.None)
var lazy = regexp2.MustCompile(`(.+?)\1+`, regexp2.None)
var lazyAnchored = regexp2.MustCompile(`^(.+?)\1+$`, regexp2.None)

func runeToStringIndex(index int, password string) int {
	runes := 0
	for i := range password {
		if runes == index {
			return i
		}
		runes++
	}
	//shouldn't really get here
	return len(password)
}

func (repeatMatch) Matches(password string) []*match.Match {
	var matches []*match.Match

	lastIndex := 0
	for lastIndex < len(password) {
		greedyMatch, err := greedy.FindStringMatchStartingAt(password, lastIndex)
		if err != nil || greedyMatch == nil {
			break
		}
		lazyMatch, err := lazy.FindStringMatchStartingAt(password, lastIndex)
		if err != nil || lazyMatch == nil {
			break
		}

		var rmatch *regexp2.Match
		var baseToken string
		if greedyMatch.Captures[0].RuneLength > lazyMatch.Captures[0].RuneLength {
			// greedy beats lazy for 'aabaab'
			//   greedy: [aabaab, aab]
			//   lazy:   [aa,     a]
			rmatch = greedyMatch
			// greedy's repeated string might itself be repeated, eg.
			// aabaab in aabaabaabaab.
			// run an anchored lazy match on greedy's repeated string
			// to find the shortest repeated string
			m, err := lazyAnchored.FindStringMatch(rmatch.Captures[0].String())
			if err != nil || m == nil {
				break
			}
			baseToken = m.GroupByNumber(1).String()
		} else {
			// lazy beats greedy for 'aaaaa'
			//   greedy: [aaaa,  aa]
			//   lazy:   [aaaaa, a]
			rmatch = lazyMatch
			baseToken = rmatch.GroupByNumber(1).String()
		}
		// FindStringMatchStartingAt takes an index into the string (basically an offset
		// into a byte array). rmatch indices will be rune offsets and so need to be converted
		// to string offsets
		i := runeToStringIndex(rmatch.RuneIndex, password)
		j := runeToStringIndex(rmatch.RuneIndex+rmatch.Captures[0].RuneLength-1, password)

		// recursively match and score the base string
		baseAnalysis := scoring.MostGuessableMatchSequence(
			baseToken,
			Omnimatch(baseToken, nil),
			false,
		)
		matches = append(matches, &match.Match{
			Pattern:     "repeat",
			I:           i,
			J:           j,
			Token:       rmatch.Captures[0].String(),
			BaseToken:   baseToken,
			BaseGuesses: baseAnalysis.Guesses,
			BaseMatches: baseAnalysis.Sequence,
			RepeatCount: rmatch.Captures[0].RuneLength / len(baseToken),
		})
		lastIndex = j + 1

	}
	return matches
}

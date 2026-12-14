package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"dn42-autopeer/internal/registry"
	"dn42-autopeer/internal/registry/facts"
	"dn42-autopeer/internal/registry/roa"
	"dn42-autopeer/internal/registry/snapshot"
	"dn42-autopeer/internal/registry/whois"
)

// timeNow is a variable so tests can pin it for golden output.
var timeNow = time.Now

type dumpOutput struct {
	Snapshot registry.SnapshotInfo `json:"snapshot"`
	ASN      *registry.ASNFacts    `json:"asn,omitempty"`
	Prefixes []registry.PrefixFact `json:"prefixes,omitempty"`
	ASSet    *registry.ASSetFacts  `json:"as_set,omitempty"`
}

func runFacts(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "dump" {
		_, _ = fmt.Fprint(stderr, "usage: dn42ctl facts dump [flags]\n")
		return 2
	}

	flags := flag.NewFlagSet("facts dump", flag.ContinueOnError)
	flags.SetOutput(stderr)
	repo := flags.String("repo", "registry.git", "path to the bare registry mirror")
	remote := flags.String("remote", "", "registry git URL or path (used for clone/fetch)")
	ref := flags.String("ref", "refs/heads/master", "ref to fetch and resolve")
	commit := flags.String("commit", "", "commit to load (defaults to the fetched head)")
	refresh := flags.Bool("refresh", false, "fetch before loading")
	asnFlag := flags.String("asn", "", "include facts and prefixes for this ASN")
	assetFlag := flags.String("as-set", "", "include the expansion of this as-set")
	roaFile := flags.String("roa-file", "", "ROA JSON dump used to fill prefix verdicts")
	whoisServer := flags.String("whois-server", "", "whois host:port for the fallback (empty disables it)")
	timeout := flags.Duration("timeout", 2*time.Minute, "overall timeout")

	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	store, err := snapshot.New(snapshot.Options{
		RepoDir: *repo,
		Remote:  *remote,
		Ref:     *ref,
		Now:     timeNow,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "dn42ctl: %v\n", err)
		return 1
	}

	target := *commit
	if *refresh || target == "" {
		target, err = store.Fetch(ctx)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "dn42ctl: %v\n", err)
			return 1
		}
	}

	index, err := store.LoadAt(ctx, target)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "dn42ctl: %v\n", err)
		return 1
	}

	var table *roa.Table
	if *roaFile != "" {
		table, err = roa.LoadFile(*roaFile)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "dn42ctl: %v\n", err)
			return 1
		}
	}

	var cache *whois.Cache
	if *whoisServer != "" {
		cache = whois.NewCache(&whois.Client{Server: *whoisServer}, time.Hour)
	}

	view := facts.New(index, table, cache, facts.Options{Now: timeNow})
	output := dumpOutput{Snapshot: view.Snapshot()}

	if *asnFlag != "" {
		asn, parseErr := registry.ParseASN(*asnFlag)
		if parseErr != nil {
			_, _ = fmt.Fprintf(stderr, "dn42ctl: %v\n", parseErr)
			return 2
		}
		found, lookupErr := view.ASN(ctx, asn)
		if lookupErr != nil {
			_, _ = fmt.Fprintf(stderr, "dn42ctl: %v\n", lookupErr)
			return 1
		}
		output.ASN = &found
		output.Prefixes = view.Prefixes(asn)
	}

	if *assetFlag != "" {
		expansion, expandErr := view.ExpandASSet(ctx, *assetFlag)
		if expandErr != nil {
			_, _ = fmt.Fprintf(stderr, "dn42ctl: %v\n", expandErr)
			return 1
		}
		output.ASSet = &expansion
	}

	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(output); err != nil {
		_, _ = fmt.Fprintf(stderr, "dn42ctl: encode output: %v\n", err)
		return 1
	}
	return 0
}

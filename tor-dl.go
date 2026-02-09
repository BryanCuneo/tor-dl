package main

/*
	tor-dl - fast large file downloader over locally installed Tor
	Copyright © 2026 Bryan Cuneo <https://github.com/BryanCuneo/tor-dl/>

	-resume added by DrJapan

	Based on torget by Michał Trojnara <https://github.com/mtrojnar/torget>

	This program is free software: you can redistribute it and/or modify
	it under the terms of the GNU General Public License as published by
	the Free Software Foundation, either version 3 of the License.

	This program is distributed in the hope that it will be useful,
	but WITHOUT ANY WARRANTY; without even the implied warranty of
	MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
	GNU General Public License for more details.

	You should have received a copy of the GNU General Public License
	along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type chunk struct {
	start   int64
	length  int64
	circuit int
	bytes   int64
	since   time.Time
	cancel  context.CancelFunc
}

type resumeChunk struct {
	Start  int64 `json:"start"`
	Length int64 `json:"length"`
}

type resumeState struct {
	Version    int           `json:"version"`
	Src        string        `json:"src"`
	Output     string        `json:"output"`
	BytesTotal int64         `json:"bytes_total"`
	Circuits   int           `json:"circuits"`
	Chunks     []resumeChunk `json:"chunks"`
}

type State struct {
	ctx         context.Context
	src         string
	output      string
	bytesTotal  int64
	bytesPrev   int64
	circuits    int
	minLifetime time.Duration
	verbose     bool
	chunks      []chunk
	done        chan int
	log         chan string
	terminal    bool
	rwmutex     sync.RWMutex
}

const torBlock = 8000 // The longest plain text block in Tor
const resumeSuffix = ".tordl.resume"

// Basic function to determine human-readable file sizes
func humanReadableSize(sizeInBytes float32) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	i := 0

	for {
		if sizeInBytes >= 1024 && i < len(units) {
			sizeInBytes /= 1024
			i += 1
		} else {
			break
		}
	}

	return fmt.Sprintf("%.2f %s", sizeInBytes, units[i])
}

func httpClient(user string) *http.Client {
	proxyUrl, err := url.Parse(fmt.Sprintf("socks5://%s:%s@127.0.0.1:%d/", user, user, torPort))
	if err != nil {
		fmt.Fprintf(errorWriter, "ERROR - Failed to parse URL with user '%s' and port '%d'\n%v", user, torPort, err)
		os.Exit(1)
	}

	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyUrl)},
	}
}

func resumeFilepath(output string) string {
	return output + resumeSuffix
}

func loadResume(path string) (resumeState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return resumeState{}, err
	}

	var state resumeState
	if err := json.Unmarshal(data, &state); err != nil {
		return resumeState{}, err
	}

	return state, nil
}

func (s *State) snapshotResume() resumeState {
	state := resumeState{
		Version:    1,
		Src:        s.src,
		Output:     s.output,
		BytesTotal: s.bytesTotal,
		Circuits:   s.circuits,
		Chunks:     make([]resumeChunk, s.circuits),
	}

	s.rwmutex.RLock()
	for i := range s.chunks {
		state.Chunks[i] = resumeChunk{Start: s.chunks[i].start, Length: s.chunks[i].length}
	}
	s.rwmutex.RUnlock()

	return state
}

func (s *State) saveResume(path string) error {
	state := s.snapshotResume()
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}

	return os.Rename(tmp, path)
}

func (s *State) startResumeWriter(path string) chan struct{} {
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if err := s.saveResume(path); err != nil {
					s.log <- fmt.Sprintf("resume save: %s", err.Error())
				}
			}
		}
	}()

	return stop
}

func NewState(ctx context.Context) *State {
	var s State
	s.circuits = circuits
	s.output = ""
	s.minLifetime = time.Duration(minLifetime) * time.Second
	s.verbose = verbose
	s.chunks = make([]chunk, s.circuits)
	s.ctx = ctx
	s.done = make(chan int)
	s.log = make(chan string, 10)
	st, _ := os.Stdout.Stat()
	s.terminal = st.Mode()&os.ModeCharDevice == os.ModeCharDevice

	return &s
}

func (s *State) printPermanent(txt string) {
	if s.terminal {
		fmt.Fprintf(messageWriter, "\r%-40s\n", txt)
	} else {
		fmt.Fprintln(messageWriter, txt)
	}
}

func (s *State) printTemporary(txt string) {
	if s.terminal {
		fmt.Fprintf(messageWriter, "\r%-40s", txt)
	}
}

func (s *State) chunkInit(id int) (client *http.Client, req *http.Request) {
	s.chunks[id].bytes = 0
	s.chunks[id].since = time.Now()
	ctx, cancel := context.WithCancel(s.ctx)
	s.chunks[id].cancel = cancel
	client = httpClient(fmt.Sprintf("tg%d", s.chunks[id].circuit))
	req, _ = http.NewRequestWithContext(ctx, "GET", s.src, nil)
	req.Header.Add("Range", fmt.Sprintf("bytes=%d-%d",
		s.chunks[id].start, s.chunks[id].start+s.chunks[id].length-1))
	return
}

func (s *State) chunkFetch(id int, client *http.Client, req *http.Request) {
	defer func() {
		s.done <- id
	}()

	if s.verbose {
		err := s.getExitNode(id, client)
		if err != nil {
			s.log <- fmt.Sprintf("getExitNode: %s", err.Error())
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		s.log <- fmt.Sprintf("Client Do: %s", err.Error())
		return
	}
	if resp.Body == nil {
		s.log <- "Client Do: No response body"
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		s.log <- fmt.Sprintf("Client Do: Unexpected HTTP status: %d", resp.StatusCode)
		return
	}

	// Open the output file
	file, err := os.OpenFile(s.output, os.O_WRONLY, 0)
	if err != nil {
		s.log <- fmt.Sprintf("os OpenFile: %s", err.Error())
		return
	}
	defer file.Close()

	_, err = file.Seek(s.chunks[id].start, io.SeekStart)
	if err != nil {
		s.log <- fmt.Sprintf("File Seek: %s", err.Error())
		return
	}

	// Copy network data to the output file
	buffer := make([]byte, torBlock)
	for {
		n, err := resp.Body.Read(buffer)
		if n > 0 {
			file.Write(buffer[:n])
			// Enough to RLock(), as we only modify our own chunk
			s.rwmutex.RLock()
			if int64(n) < s.chunks[id].length {
				s.chunks[id].start += int64(n)
				s.chunks[id].length -= int64(n)
				s.chunks[id].bytes += int64(n)
			} else {
				s.chunks[id].length = 0
			}
			s.rwmutex.RUnlock()
			if s.chunks[id].length == 0 {
				break
			}
		}
		if err != nil {
			s.log <- fmt.Sprintf("ReadCloser Read: %s", err.Error())
			break
		}
	}
}

func (s *State) getExitNode(id int, client *http.Client) error {
	req, _ := http.NewRequest(http.MethodGet, "https://check.torproject.org/api/ip", nil)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("client Do: %s", err.Error())
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("client Do: Unexpected HTTP status: %d", resp.StatusCode)
	}
	if resp.Body == nil {
		return fmt.Errorf("client Do: No response body")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("io ReadAll: %s", err.Error())
	}

	s.log <- fmt.Sprintf("Circuit #%d: Exit node: %s", id, body)
	return nil
}

func (s *State) printLogs() {
	n := len(s.log)
	logs := make([]string, n+1)
	for i := 0; i < n; i++ {
		logs[i] = <-s.log
	}
	logs[n] = "stop" // Not an expected log line
	sort.Strings(logs)
	prevLog := "start" // Not an expected log line
	cnt := 0
	for _, log := range logs {
		if log == prevLog {
			cnt++
		} else {
			if cnt > 0 {
				if cnt > 1 {
					prevLog = fmt.Sprintf("%s (%d times)", prevLog, cnt)
				}
				s.printPermanent(prevLog)
			}
			prevLog = log
			cnt = 1
		}
	}
}

func (s *State) ignoreLogs() {
	for len(s.log) > 0 {
		<-s.log
	}
}

func (s *State) statusLine() (status string) {
	// Calculate bytes transferred since the previous invocation
	var progressMessage string
	curr := s.bytesTotal

	s.rwmutex.RLock()
	for id := range s.circuits {
		curr -= s.chunks[id].length
	}
	s.rwmutex.RUnlock()

	if curr == s.bytesPrev {
		progressMessage = "stalled"
	} else {
		seconds := (s.bytesTotal - curr) / (curr - s.bytesPrev)
		progressMessage = fmt.Sprintf("%s/s, ETA %d:%02d:%02d",
			humanReadableSize(float32(curr-s.bytesPrev)),
			seconds/3600, seconds/60%60, seconds%60)
	}
	status = fmt.Sprintf("%6.2f%% done, %s",
		100*float32(curr)/float32(s.bytesTotal), progressMessage)

	s.bytesPrev = curr
	return
}

func (s *State) progress() {
	if s.verbose {
		s.printLogs()
	} else {
		s.ignoreLogs()
	}
	s.printTemporary(s.statusLine())
}

// Kill the worst performing circuit
func (s *State) darwin() {
	victim := -1
	var slowest float64
	now := time.Now()

	s.rwmutex.Lock()
	for id := range s.chunks {
		if s.chunks[id].cancel == nil {
			continue
		}
		eplased := now.Sub(s.chunks[id].since)
		if eplased < s.minLifetime {
			continue
		}
		throughput := float64(s.chunks[id].bytes) / eplased.Seconds()
		if victim >= 0 && throughput >= slowest {
			continue
		}
		victim = id
		slowest = throughput
	}
	if victim >= 0 {
		s.chunks[victim].cancel()
		s.chunks[victim].cancel = nil
	}
	s.rwmutex.Unlock()
}

func (s *State) getOutputFilepath() {
	var filename string

	_, err := os.Stat(destination)
	if errors.Is(err, fs.ErrNotExist) {
		if force {
			os.MkdirAll(destination, os.ModePerm)
		} else {
			fmt.Fprintf(messageWriter, "WARNING: Unable to find destination \"%s\". Trying current directory instead.\n", destination)
			destination = "."
		}
	}

	// If no -name argument provided, extract the filename from the URL
	if name == "" {
		srcUrl, _ := url.Parse(s.src) // We've already parsed the URL, ignore errors here
		path := srcUrl.EscapedPath()
		slash := strings.LastIndex(path, "/")

		if slash >= 0 {
			filename = path[slash+1:]
		} else {
			filename = path
		}
		if filename == "" {
			filename = "index"
		}

		// Remove URL formatting (e.g. "%20" -> " ", "%C3" -> "ö")
		decoded, err := url.QueryUnescape(filename)
		if err != nil {
			fmt.Fprintf(messageWriter, "WARNING: Cannot decode \"%s\" - %v\n", filename, err)
		} else {
			filename = decoded
		}
	} else {
		filename = name
	}

	s.output = filepath.Join(destination, filename)
}

func (s *State) Fetch(src string) int {
	var stopStatus chan bool
	var resumeStop chan struct{}
	var resumeData *resumeState
	
	s.src = src
	startTime := time.Now()

	s.getOutputFilepath()
	resumePath := resumeFilepath(s.output)
	
	// If the file already exists, the resume data exists and is available, and the -force argument was not used, exit
	if resume {
		if data, err := loadResume(resumePath); err == nil {
			resumeData = &data
		} else if !errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintf(messageWriter, "WARNING: Unable to read resume data: %v\n", err)
		}
	}

	if resume && resumeData == nil {
		if _, err := os.Stat(s.output); err == nil && !force {
			fmt.Fprintf(errorWriter, "ERROR: \"%s\" already exists and no resume data found. Use -force to overwrite or delete the file.\n", s.output)
			return 1
		}
	}
	
	fmt.Fprintf(messageWriter, "Output file:\t\t%s\n", s.output)

	// Get the target length
	client := httpClient("tordl")
	resp, err := client.Head(s.src)
	if err != nil {
		fmt.Fprintf(errorWriter, "ERROR - Unable to connect to Tor proxy. Is it running?: %v\n", err)
		return 1
	}
	if resp.ContentLength <= 0 {
		fmt.Fprintln(errorWriter, "ERROR - Failed to retrieve download length")
		return 1
	}
	s.bytesTotal = resp.ContentLength
	fmt.Fprintf(messageWriter, "Download filesize:\t%s\n", humanReadableSize(float32(s.bytesTotal)))

	//Resume data errors (URLs don't match, resume size doesn't match, resume data is invalid)
	seq := 0
	if resumeData != nil {
		if _, err := os.Stat(s.output); err != nil {
			fmt.Fprintf(errorWriter, "ERROR: Output file missing for resume: %s\n", s.output)
			return 1
		}

		if resumeData.Circuits != s.circuits {
			fmt.Fprintf(messageWriter, "WARNING: Resume data uses %d circuits; overriding -circuits.\n", resumeData.Circuits)
		}
		s.circuits = resumeData.Circuits
		s.chunks = make([]chunk, s.circuits)
		for i := range s.chunks {
			s.chunks[i].start = resumeData.Chunks[i].Start
			s.chunks[i].length = resumeData.Chunks[i].Length
			s.chunks[i].circuit = i
		}

		remaining := int64(0)
		for i := range s.chunks {
			remaining += s.chunks[i].length
		}
		s.bytesPrev = s.bytesTotal - remaining

		if remaining == 0 {
			s.printPermanent("Download already complete.")
			if err := os.Remove(resumePath); err != nil && !errors.Is(err, fs.ErrNotExist) {
				fmt.Fprintf(messageWriter, "WARNING: Unable to remove resume file: %v\n", err)
			}
			return 0
		}
		seq = s.circuits
		} else {
		// If the file already exists and the -force argument was not used, exit
		if _, err := os.Stat(s.output); err == nil && !force {
			fmt.Fprintf(errorWriter, "ERROR: \"%s\" already exists. Skipping.\n", s.output)
			return 1
		}

	// Create the output file. This will overwrite an existing file
	file, err := os.Create(s.output)
	if file != nil {
		file.Close()
	}
	if err != nil {
		fmt.Fprintln(messageWriter, err.Error())
		return 1
	}
	if err := os.Remove(resumePath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintf(messageWriter, "WARNING: Unable to remove resume file: %v\n", err)
	}
		
	// Initialize chunks
	chunkLen := s.bytesTotal / int64(s.circuits)
	for id := range s.chunks {
			s.chunks[id].start = int64(id) * chunkLen
			s.chunks[id].length = chunkLen
			s.chunks[id].circuit = seq
			seq++
		}
		s.chunks[s.circuits-1].length += s.bytesTotal % int64(s.circuits)
	}

	// Start resume writer if enabled
	if resume {
		if err := s.saveResume(resumePath); err != nil {
			fmt.Fprintf(messageWriter, "WARNING: Unable to write resume data: %v\n", err)
		} else {
			resumeStop = s.startResumeWriter(resumePath)
		}
	}

	// If not -quiet or -silent, update status message every 1 second
	if !quiet && !silent {
		stop_status = make(chan bool)
		go func() {
			for {
				time.Sleep(time.Second)

				select {
				case <-stop_status:
					close(stop_status)
					return
				default:
					s.progress()
				}
			}
		}()
	}

	// Spawn initial fetchers
	go func() {
		for id := range s.chunks {
			if s.chunks[id].length == 0 {
				continue
			}
			client, req := s.chunkInit(id)
			go s.chunkFetch(id, client, req)
			time.Sleep(499 * time.Millisecond) // Be gentle to the local tor daemon
		}
	}()
	
	// Spawn additional fetchers as needed
	for {
		select {
		case id := <-s.done:
			if s.chunks[id].length > 0 {
				// Error. Resume in a new and hopefully faster circuit
				s.chunks[id].circuit = seq
				seq++
			} else {
				// Completed
				longest := 0
				s.rwmutex.RLock()
				for i := 1; i < s.circuits; i++ {
					if s.chunks[i].length > s.chunks[longest].length {
						longest = i
					}
				}
				s.rwmutex.RUnlock()

				if s.chunks[longest].length == 0 {
					// All done
					howLong := time.Since(startTime)
					averageSpeed := humanReadableSize(float32(s.bytesTotal) / float32(howLong.Seconds()))

					// Clear progress, otherwise some text artifacts remain
					s.printTemporary(strings.Repeat(" ", 42))

					s.printPermanent(fmt.Sprintf("Download completed in:\t%s (%s/s)",
						howLong.Round(time.Second),
						averageSpeed))

					if resumeStop != nil {
						close(resumeStop)
						resumeStop = nil
					}
					if resume {
						if err := os.Remove(resumePath); err != nil && !errors.Is(err, fs.ErrNotExist) {
							fmt.Fprintf(messageWriter, "WARNING: Unable to remove resume file: %v\n", err)
						}
					}
					if stopStatus != nil {
					stopstatus <- true
					}
					return 0
				}
				if s.chunks[longest].length <= 5*torBlock {
					// Too short to split
					continue
				}

				// This circuit is faster, so we split 80%/20%
				s.rwmutex.Lock()
				s.chunks[id].length = s.chunks[longest].length * 4 / 5
				s.chunks[longest].length -= s.chunks[id].length
				s.chunks[id].start = s.chunks[longest].start + s.chunks[longest].length
				s.rwmutex.Unlock()
			}

			client, req := s.chunkInit(id)
			go s.chunkFetch(id, client, req)
		case <-time.After(time.Second * 30):
			s.darwin()
		}
	}
}

var allowHttp bool
var circuits int
var destination string
var force bool
var minLifetime int
var name string
var quiet bool
var resume bool
var silent bool
var torPort int
var verbose bool

var errorWriter io.Writer
var messageWriter io.Writer

func init() {
	// Set up CLI arguments
	flag.BoolVar(&allowHttp, "allow-http", false, "Allow tor-dl to download files over HTTP instead of HTTPS. Not recommended!")

	flag.IntVar(&circuits, "circuits", 20, "Concurrent circuits.")
	flag.IntVar(&circuits, "c", 20, "Concurrent circuits.")

	flag.StringVar(&destination, "destination", ".", "Output directory.")
	flag.StringVar(&destination, "d", ".", "Output directory.")

	flag.BoolVar(&force, "force", false, "Will create parent folder(s) and/or overwrite existing files.")

	flag.IntVar(&minLifetime, "min-lifetime", 10, "Minimum circuit lifetime. (seconds)")
	flag.IntVar(&minLifetime, "l", 10, "Minimum circuit lifetime. (seconds)")

	flag.StringVar(&name, "name", "", "Output filename.")
	flag.StringVar(&name, "n", "", "Output filename.")

	flag.BoolVar(&quiet, "quiet", false, "Suppress most text output (still show errors).")
	flag.BoolVar(&quiet, "q", false, "Suppress most text output (still show errors).")

	flag.BoolVar(&resume, "resume", false, "Resume download if a matching .tordl.resume file exists.")
	flag.BoolVar(&resume, "r", false, "Resume download if a matching .tordl.resume file exists.")
	
	flag.BoolVar(&silent, "silent", false, "Suppress all text output (including errors).")
	flag.BoolVar(&silent, "s", false, "Suppress all text output (including errors).")

	flag.IntVar(&torPort, "tor-port", 9050, "Port your Tor service is listening on.")
	flag.IntVar(&torPort, "p", 9050, "Port your Tor service is listening on.")

	flag.BoolVar(&verbose, "verbose", false, "Show iagnostic details.")
	flag.BoolVar(&verbose, "v", false, "Show iagnostic details.")

	// Custom usage message to avoid duplicate entries for long & short flags
	flag.Usage = func() {
		w := flag.CommandLine.Output()
		msg := `tor-dl - fast large file downloader over locally installed Tor
Copyright © 2026 Bryan Cuneo <https://github.com/BryanCuneo/tor-dl/>
Licensed under GNU GPL version 3 <https://www.gnu.org/licenses/>
Based on torget by Michał Trojnara <https://github.com/mtrojnar/torget>

Usage: tor-dl [FLAGS] {file.txt | URL [URL2...]}
  -allow-http bool
        Allow tor-dl to download files over HTTP instead of HTTPS. Not recommended!
  -circuits, -c int
        Concurrent circuits. (default 20)
  -destination, -d string
        Output directory. (default current directory)
  -force bool
        Will create parent folder(s) and/or overwrite existing files.
  -min-lifetime, -l int
        Minimum circuit lifetime (seconds). (default 10)
  -name, -n string
        Output filename. (default filename from URL)
  -quiet, -q bool
        Suppress most text output (still show errors).
  -resume, -r bool
        Resume download if a matching .tordl.resume file exists.
  -silent, -s bool
        Suppress all text output (including errors).
  -tor-port, -p int
        Port your Tor service is listening on. (default 9050)
  -verbose, -v
        Show diagnostic details.`

		fmt.Fprintln(w, msg)
	}
}

func main() {
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(0)
	}

	// If the -quiet or -silent argument was used, don't print non-error text
	if quiet || silent {
		messageWriter = io.Discard

		// if -silent argument was used, also don't print errors
		if silent {
			errorWriter = io.Discard
		} else {
			errorWriter = os.Stderr
		}
	} else {
		messageWriter = os.Stdout
		errorWriter = os.Stderr
	}

	var uris []string

	if flag.NArg() == 1 {
		// Only one non-flag argument. Check if it's a URL or a text file
		if _, err := os.Stat(flag.Arg(0)); err == nil {
			// Found a file on disk, read URLs from it
			file, err := os.Open(flag.Arg(0))
			if err != nil {
				fmt.Fprintf(errorWriter, "ERROR: argument \"%s\" is not a valid URL or file.\n%v\n", flag.Arg(0), err)
				os.Exit(1)
			}
			defer file.Close()

			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				line := scanner.Text()
				// Filter out blank lines
				if line != "" {
					uris = append(uris, line)
				}
			}
		} else {
			// No file found on disk, treating argument as URL
			uris = append(uris, flag.Arg(0))
		}
	} else {
		// Multiple URLs passed as non-flag arguments
		uris = flag.Args()
	}

	if len(uris) > 1 {
		fmt.Fprintf(messageWriter, "Downloading %d files.\n", len(uris))

		// Ignore the -name argument when multiple files are provided, just use the URL's filename
		if name != "" {
			fmt.Fprintln(messageWriter, "WARNING: The -name argument is not usable when multiple URLs are provided. Ignoring.")
			name = ""
		}
	} else if len(uris) < 1 {
		fmt.Fprintln(errorWriter, "ERROR: No URLs found.")
		os.Exit(1)
	}

	bkgr := context.Background()

	// Iterate over each URL passed as an argument and download the file
	for i, uri := range uris {
		u, err := url.ParseRequestURI(uri)
		if err != nil {
			fmt.Fprintf(errorWriter, "ERROR: \"%s\" is not a valid URL.\n", uri)
			continue
		}

		if len(uris) > 1 {
			fmt.Fprintf(messageWriter, "\n[%d/%d] - %s\n", i+1, len(uris), uri)
		}

		if !allowHttp && u.Scheme != "https" {
			fmt.Fprintf(errorWriter, "ERROR: \"%s\" is not using HTTPS.\n\tIf you absolutely must use HTTP, use the -allow-http flag. This is dangerous and not recommended!\n", uri)
			continue
		}

		ctx := context.WithoutCancel(bkgr)
		state := NewState(ctx)
		state.Fetch(uri)
	}
}

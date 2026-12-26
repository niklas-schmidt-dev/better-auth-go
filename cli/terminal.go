package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

func isTerminal(stream any) bool {
	f, ok := stream.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// colored reports whether a stream shows colors. See https://no-color.org.
func (a *App) colored(w io.Writer) bool {
	return a.getenv("NO_COLOR") == "" && a.getenv("TERM") != "dumb" && a.terminal(w)
}

type color string

const (
	bold   color = "\x1b[1m"
	red    color = "\x1b[31m"
	green  color = "\x1b[32m"
	yellow color = "\x1b[33m"
	gray   color = "\x1b[90m"
	reset        = "\x1b[0m"
)

func (a *App) paint(w io.Writer, c color, text string) string {
	if !a.colored(w) {
		return text
	}
	return string(c) + text + reset
}

// notef, successf, warnf and errorf write lines to standard error.
func (a *App) notef(format string, args ...any) { a.line(gray, "", format, args...) }

func (a *App) successf(format string, args ...any) { a.line(green, "", format, args...) }

func (a *App) warnf(format string, args ...any) { a.line(yellow, "Warning: ", format, args...) }

func (a *App) errorf(format string, args ...any) { a.line(red, "Error: ", format, args...) }

func (a *App) line(c color, prefix, format string, args ...any) {
	fmt.Fprintln(a.Stderr, a.paint(a.Stderr, c, prefix+fmt.Sprintf(format, args...)))
}

// interactive reports whether somebody can answer a question.
func (a *App) interactive() bool {
	return a.getenv("CI") == "" && a.terminal(a.Stdin) && a.terminal(a.Stderr)
}

// ask writes a question to standard error, so that a redirected output holds the
// result only, and returns the answer. In a script it fails with an error that
// names what to pass instead.
func (r *run) ask(ctx context.Context, question, action, instead string, secret bool) (string, error) {
	unanswered := Usagef("cannot %s without %s, since there is no terminal to ask", action, instead)
	if !r.interactive() {
		return "", unanswered
	}
	fmt.Fprint(r.Stderr, r.paint(r.Stderr, bold, question)+" ")
	restore := func() {}
	if f, ok := r.Stdin.(*os.File); ok && secret {
		// Reading a password turns the echo off until it returns, which it does
		// not after an interrupt.
		if state, err := term.GetState(int(f.Fd())); err == nil {
			restore = func() { _ = term.Restore(int(f.Fd()), state) }
		}
	}
	type answer struct {
		text string
		err  error
	}
	answers := make(chan answer, 1)
	go func() {
		text, err := r.readLine(secret)
		answers <- answer{text, err}
	}()
	select {
	case a := <-answers:
		if errors.Is(a.err, io.EOF) && a.text == "" {
			fmt.Fprintln(r.Stderr)
			return "", unanswered
		}
		if a.err != nil && !errors.Is(a.err, io.EOF) {
			return "", a.err
		}
		return strings.TrimSpace(a.text), nil
	case <-ctx.Done():
		restore()
		fmt.Fprintln(r.Stderr)
		return "", errCanceled
	}
}

func (a *App) readLine(secret bool) (string, error) {
	if f, ok := a.Stdin.(*os.File); ok && secret {
		text, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(a.Stderr)
		return string(text), err
	}
	return a.lines.ReadString('\n')
}

// confirm asks a question that --yes answers. It returns errCanceled for no, which
// is the default.
func (r *run) confirm(ctx context.Context, question, action string) error {
	answer, err := r.ask(ctx, question+" [y/N]", action, "--yes", false)
	if err != nil {
		return err
	}
	if answer = strings.ToLower(answer); answer != "y" && answer != "yes" {
		return errCanceled
	}
	return nil
}

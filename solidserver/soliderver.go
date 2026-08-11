package solidserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"golang.org/x/crypto/sha3"
	"io/ioutil"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/parnurzeal/gorequest"
)

type HttpRequestFunc func(*gorequest.SuperAgent, string) *gorequest.SuperAgent

var httpRequestMethods = map[string]HttpRequestFunc{
	"post":   (*gorequest.SuperAgent).Post,
	"put":    (*gorequest.SuperAgent).Put,
	"delete": (*gorequest.SuperAgent).Delete,
	"get":    (*gorequest.SuperAgent).Get,
}

const regexpIPPort = `^!?(([0-9]{1,3})\.){3}[0-9]{1,3}:[0-9]{1,5}$`
const regexpHostname = `^(([a-z0-9]|[a-z0-9][a-z0-9\-]*[a-z0-9])\.)*([a-z0-9]|[a-z0-9][a-z0-9\-]*[a-z0-9])$`
const regexpNetworkAcl = `^(([0-9]{1,3}\.){3}[0-9]{1,3}(\/([0-9]|[1-2][0-9]|3[0-2]))?)|((([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))(/(1[012][0-9]|[1-9][0-9]|[0-9]))?)$`
const maxAttempts = 5

type SOLIDserver struct {
	Ctx                      context.Context
	Host                     string
	UseToken                 bool
	Username                 string
	Password                 string
	BaseUrl                  string
	SSLVerify                bool
	AdditionalTrustCertsFile string
	Timeout                  int
	Version                  int
	Authenticated            bool
	ProxyURL                 string
}

func retryAfter(attempt int) time.Duration {
	// No Retry-After: exponential backoff + jitter.
	base := time.Second * time.Duration(1<<(attempt-1))
	jitter := time.Duration(rand.Intn(1000)) * time.Millisecond

	return base + jitter
}

func NewSOLIDserver(ctx context.Context, host string, use_token bool, username string, password string, sslverify bool, certsfile string, timeout int, version string, proxyURL string) (*SOLIDserver, diag.Diagnostics) {
	s := &SOLIDserver{
		Ctx:                      ctx,
		Host:                     host,
		UseToken:                 use_token,
		Username:                 username,
		Password:                 password,
		BaseUrl:                  "https://" + host,
		SSLVerify:                sslverify,
		AdditionalTrustCertsFile: certsfile,
		Timeout:                  timeout,
		Version:                  0,
		Authenticated:            false,
		ProxyURL:                 proxyURL,
	}

	if err := s.GetVersion(version); err != nil {
		return nil, err
	}

	return s, nil
}

func GenerateSignature(url string, method string, secret string, ts int64) [32]byte {
	s := fmt.Sprintf("%s\n%d\n%s\n%s", secret, ts, strings.ToUpper(method), url)
	buf := []byte(s)
	return sha3.Sum256(buf)
}

func sleepWithContext(ctx context.Context, delay time.Duration) error {
    timer := time.NewTimer(delay)
    defer timer.Stop()

    select {
        case <-timer.C:
            return nil
        case <-ctx.Done():
            return ctx.Err()
        }
}

func SubmitRequest(
	s *SOLIDserver,
	apiclient *gorequest.SuperAgent,
	method string,
	service string,
	parameters string,
) (*http.Response, string, error) {

    var resp *http.Response = nil
    var body string = ""
    var errs []error = nil
    var requestUrl string = ""

	rootCAs, x509err := x509.SystemCertPool()

	if rootCAs == nil || x509err != nil {
		rootCAs = x509.NewCertPool()
	}

	if s.AdditionalTrustCertsFile != "" {
		certs, readErr := ioutil.ReadFile(s.AdditionalTrustCertsFile)
		if readErr != nil {
			return nil, "", fmt.Errorf(
				"failed to read %q: %w",
				s.AdditionalTrustCertsFile,
				readErr,
			)
		}

		if ok := rootCAs.AppendCertsFromPEM(certs); !ok {
			tflog.Debug(
				s.Ctx,
				"No certificates appended, using system certificates only",
			)
		}
	}

	apiclient.Timeout(time.Duration(s.Timeout) * time.Second)

	for attempt := 1; attempt <= maxAttempts; attempt++ {

    httpFunc, ok := httpRequestMethods[method]
    if !ok {
        return nil, "", fmt.Errorf(
            "unsupported HTTP request %q",
            method,
        )
    }

    requestUrl = fmt.Sprintf(
        "%s/%s?%s",
        s.BaseUrl,
        service,
        parameters,
    )

    tflog.Debug(
        s.Ctx,
        fmt.Sprintf(
            "SOLIDserver API attempt %d/%d: %s %s",
            attempt,
            maxAttempts,
            method,
            requestUrl,
        ),
    )

    // Small jitter to spread simultaneous Terraform requests.
    time.Sleep(time.Duration(rand.Intn(16)) * time.Millisecond)

    if s.UseToken {
        timestamp := time.Now().Unix()

        signature := GenerateSignature(
            requestUrl,
            method,
            s.Password,
            timestamp,
        )

        resp, body, errs = httpFunc(apiclient, requestUrl).
            TLSClientConfig(&tls.Config{
                InsecureSkipVerify: !s.SSLVerify,
                RootCAs:             rootCAs,
            }).
            Set(
                "X-SDS-TS",
                fmt.Sprintf("%d", timestamp),
            ).
            Set(
                "Authorization",
                fmt.Sprintf(
                    "SDS %s:%x",
                    s.Username,
                    signature,
                ),
            ).
            End()

    } else {
        resp, body, errs = httpFunc(apiclient, requestUrl).
            TLSClientConfig(&tls.Config{
                InsecureSkipVerify: !s.SSLVerify,
                RootCAs:             rootCAs,
            }).
            Set(
                "X-IPM-Username",
                base64.StdEncoding.EncodeToString(
                    []byte(s.Username),
                ),
            ).
            Set(
                "X-IPM-Password",
                base64.StdEncoding.EncodeToString(
                    []byte(s.Password),
                ),
            ).
            End()
    }

    // ---------------------------------------------------------
    // Transport errors
    // ---------------------------------------------------------

    if len(errs) > 0 {
    retry := false

        for _, requestErr := range errs {
            if netErr, ok := requestErr.(net.Error); ok && netErr.Timeout() {
                if attempt == maxAttempts {
                    return nil, "", fmt.Errorf(
                        "SOLIDserver API timeout after %d attempts: %w",
                        maxAttempts,
                        requestErr,
                    )
                }

                delay := retryAfter(attempt)

                tflog.Warn(
                    s.Ctx,
                    fmt.Sprintf(
                        "SOLIDserver API timeout on attempt %d/%d; retrying in %s",
                        attempt,
                        maxAttempts,
                        delay,
                    ),
                )

                if err := sleepWithContext(s.Ctx, delay); err != nil {
                    return nil, "", fmt.Errorf(
                        "SOLIDserver retry canceled after attempt %d/%d: %w",
                        attempt,
                        maxAttempts,
                        err,
                    )
                }

                retry = true
                break
            }

            return nil, "", fmt.Errorf(
                "SOLIDserver API request failed: %w",
                requestErr,
            )
        }

        if retry {
            continue
        }
    }

    // ---------------------------------------------------------
    // HTTP error codes
    // ---------------------------------------------------------

    if resp != nil && (resp.StatusCode == http.StatusTooManyRequests ||
        resp.StatusCode >= 500 && resp.StatusCode <= 599) {

        if attempt == maxAttempts {
            return resp, body, fmt.Errorf(
                "SOLIDserver API returned HTTP %d after %d attempts",
                resp.StatusCode,
                maxAttempts,
            )
        }

        var delay time.Duration

        if resp.StatusCode == http.StatusTooManyRequests {
            // SOLIDserver rate limiting: use a longer delay than
            // the normal 5xx exponential backoff.
            delay = 10 * time.Second
            delay += time.Duration(rand.Intn(5000)) * time.Millisecond
        } else {
            delay = retryAfter(attempt)
        }

        tflog.Warn(
            s.Ctx,
            fmt.Sprintf(
                "SOLIDserver API returned HTTP %d on attempt %d/%d; retrying in %s",
                resp.StatusCode,
                attempt,
                maxAttempts,
                delay,
            ),
        )

        time.Sleep(delay)

        continue
    }


    // ---------------------------------------------------------
    // Everything else: return immediately
    // ---------------------------------------------------------

    return resp, body, nil
}

return nil, "", fmt.Errorf(
    "SOLIDserver API request failed after %d attempts",
    maxAttempts,
)
}

func (s *SOLIDserver) GetVersion(version string) diag.Diagnostics {

	apiclient := gorequest.New()
	apiclient.Proxy(s.ProxyURL)

	parameters := url.Values{}
	parameters.Add("WHERE", "member_is_me='1'")

	resp, body, err := SubmitRequest(s, apiclient, "get", "rest/member_list", parameters.Encode())

	if err == nil && resp.StatusCode == 200 {
		var buf [](map[string]interface{})
		json.Unmarshal([]byte(body), &buf)

		if rversion, rversionExist := buf[0]["member_version"].(string); rversionExist {
			//tflog.Debug(s.Ctx, fmt.Sprintf("Version: %s\n", rversion))
			StrVersion := strings.Split(rversion, ".")

			// Computing version number
			for i := 0; i < len(StrVersion) && i < 3; i++ {
				num, numErr := strconv.Atoi(StrVersion[i])
				if numErr == nil {
					s.Version = s.Version*10 + num
				} else {
					s.Version = s.Version*10 + 0
				}
			}

			// Handling new branch version
			if s.Version < 100 {
				s.Version = s.Version * 10
			}

			tflog.Debug(s.Ctx, fmt.Sprintf("SOLIDserver version retrieved from remote SOLIDserver: %d\n", s.Version))

			return nil
		}
	}

	if err == nil && (400 <= resp.StatusCode && resp.StatusCode < 500) {
		if resp.StatusCode == 412 {
			return diag.Errorf("Error retrieving SOLIDserver Version (Possible time drift). Consider investigating time drift issue.\n")
		}

		if version != "" {
			StrVersion := strings.Split(version, ".")

			for i := 0; i < len(StrVersion) && i < 3; i++ {
				num, numErr := strconv.Atoi(StrVersion[i])
				if numErr == nil {
					s.Version = s.Version*10 + num
				} else {
					s.Version = s.Version*10 + 0
				}
			}
			tflog.Debug(s.Ctx, fmt.Sprintf("Error retrieving SOLIDserver Version (Insufficient Permissions)."))
			tflog.Debug(s.Ctx, fmt.Sprintf("SOLIDserver version retrived from local provider parameter: %d\n", s.Version))

			return nil
		} else {
			return diag.Errorf("Error retrieving SOLIDserver Version (Insufficient Permissions). Consider setting the SOLIDserver's version using the provider options.\n")
		}
	}

	if err != nil {
		return diag.Errorf("Error retrieving SOLIDserver Version (%s)\n", err)
	}

	return diag.Errorf("Error retrieving SOLIDserver Version (No Answer)\n")
}

func (s *SOLIDserver) Request(method string, service string, parameters *url.Values) (*http.Response, string, error) {
	var resp *http.Response = nil
	var body string = ""
	var err error = nil

	apiclient := gorequest.New()
	apiclient.Proxy(s.ProxyURL)

	if s.ProxyURL != "" {
		tflog.Debug(s.Ctx, fmt.Sprintf("Using proxy URL: %q\n", s.ProxyURL))
	}

	resp, body, err = SubmitRequest(s, apiclient, method, service, parameters.Encode())

	if err != nil {
		return nil, "", fmt.Errorf("SOLIDServer - Error initiating API call (%q)\n", err)
	}

	if len(body) > 0 && body[0] == '{' && body[len(body)-1] == '}' {
		tflog.Debug(s.Ctx, fmt.Sprintf("Repacking HTTP JSON Body\n"))
		body = "[" + body + "]"
	}

	if s.Authenticated == false && (200 <= resp.StatusCode && resp.StatusCode <= 204) {
		s.Authenticated = true
	}

	return resp, body, nil
}

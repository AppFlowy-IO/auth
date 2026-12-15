package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/observability"
	"github.com/supabase/auth/internal/storage"
	"github.com/supabase/auth/internal/utilities"
)

func TestHandleResponseErrorWithHTTPError(t *testing.T) {
	examples := []struct {
		HTTPError    *HTTPError
		APIVersion   string
		ExpectedBody string
	}{
		{
			HTTPError:    apierrors.NewBadRequestError(apierrors.ErrorCodeBadJSON, "Unable to parse JSON"),
			APIVersion:   "",
			ExpectedBody: "{\"code\":400,\"error_code\":\"" + apierrors.ErrorCodeBadJSON + "\",\"msg\":\"Unable to parse JSON\"}",
		},
		{
			HTTPError:    apierrors.NewBadRequestError(apierrors.ErrorCodeBadJSON, "Unable to parse JSON"),
			APIVersion:   "2023-12-31",
			ExpectedBody: "{\"code\":400,\"error_code\":\"" + apierrors.ErrorCodeBadJSON + "\",\"msg\":\"Unable to parse JSON\"}",
		},
		{
			HTTPError:    apierrors.NewBadRequestError(apierrors.ErrorCodeBadJSON, "Unable to parse JSON"),
			APIVersion:   "2024-01-01",
			ExpectedBody: "{\"code\":\"" + apierrors.ErrorCodeBadJSON + "\",\"message\":\"Unable to parse JSON\"}",
		},
		{
			HTTPError: &HTTPError{
				HTTPStatus: http.StatusBadRequest,
				Message:    "Uncoded failure",
			},
			APIVersion:   "2024-01-01",
			ExpectedBody: "{\"code\":\"" + apierrors.ErrorCodeUnknown + "\",\"message\":\"Uncoded failure\"}",
		},
		{
			HTTPError: &HTTPError{
				HTTPStatus: http.StatusInternalServerError,
				Message:    "Unexpected failure",
			},
			APIVersion:   "2024-01-01",
			ExpectedBody: "{\"code\":\"" + apierrors.ErrorCodeUnexpectedFailure + "\",\"message\":\"Unexpected failure\"}",
		},
	}

	for _, example := range examples {
		rec := httptest.NewRecorder()
		req, err := http.NewRequest(http.MethodPost, "http://example.com", nil)
		require.NoError(t, err)

		if example.APIVersion != "" {
			req.Header.Set(APIVersionHeaderName, example.APIVersion)
		}

		HandleResponseError(example.HTTPError, rec, req)

		require.Equal(t, example.HTTPError.HTTPStatus, rec.Code)
		require.Equal(t, example.ExpectedBody, rec.Body.String())
	}
}

// TestHandleResponseErrorWithPostgresError raises errors through the real
// database connection. It fails when utilities.NewPostgresError no longer
// matches the error type of the driver in use, for example after a driver
// upgrade, which would silently turn the messages and status codes that
// hooks and triggers raise into generic internal server errors.
func TestHandleResponseErrorWithPostgresError(t *testing.T) {
	examples := []struct {
		Desc string
		// Raise returns the error of a failing statement.
		Raise func(t *testing.T, conn *storage.Connection) error

		// Code is empty when the error must not be exposed.
		Code       string
		HTTPStatus int
		Message    string
		Detail     string
		Hint       string
	}{
		{
			Desc: "RAISE EXCEPTION",
			Raise: func(t *testing.T, conn *storage.Connection) error {
				return conn.RawQuery("do $$ begin raise exception 'hook says no'; end $$").Exec()
			},
			Code:       "P0001",
			HTTPStatus: http.StatusInternalServerError,
			Message:    "hook says no",
		},
		{
			Desc: "RAISE EXCEPTION with a PTxxx status code",
			Raise: func(t *testing.T, conn *storage.Connection) error {
				return conn.RawQuery("do $$ begin raise exception 'no tea' using errcode = 'PT418', detail = 'a detail', hint = 'a hint'; end $$").Exec()
			},
			Code:       "PT418",
			HTTPStatus: http.StatusTeapot,
			Message:    "no tea",
			Detail:     "a detail",
			Hint:       "a hint",
		},
		{
			// Pop wraps the driver error of a failed insert.
			Desc: "unique violation",
			Raise: func(t *testing.T, conn *storage.Connection) error {
				require.NoError(t, models.TruncateAll(conn))

				user, err := models.NewUser("", "first@example.com", "", "authenticated", nil)
				require.NoError(t, err)
				user.ID = uuid.Must(uuid.FromString("11111111-2222-4333-8444-555555555555"))
				require.NoError(t, conn.Create(user))

				duplicate, err := models.NewUser("", "second@example.com", "", "authenticated", nil)
				require.NoError(t, err)
				duplicate.ID = user.ID
				return conn.Create(duplicate)
			},
			Code:       "23505",
			HTTPStatus: http.StatusInternalServerError,
			Message:    `duplicate key value violates unique constraint "users_pkey"`,
			Detail:     "Key (id)=(11111111-2222-4333-8444-555555555555) already exists.",
		},
		{
			Desc: "an error that is not exposed",
			Raise: func(t *testing.T, conn *storage.Connection) error {
				return conn.RawQuery("select * from a_table_that_does_not_exist").Exec()
			},
		},
	}

	// The errors must be recognized with and without the OpenTelemetry
	// wrapper around the database driver.
	for _, instrumented := range []bool{true, false} {
		config, err := conf.LoadGlobal(apiTestConfig)
		require.NoError(t, err)
		config.Tracing.Enabled = instrumented
		config.Metrics.Enabled = instrumented

		conn, err := storage.Dial(config)
		require.NoError(t, err)

		for _, example := range examples {
			err := example.Raise(t, conn)
			require.Error(t, err, example.Desc)

			rec := httptest.NewRecorder()
			req, rerr := http.NewRequest(http.MethodPost, "http://example.com", nil)
			require.NoError(t, rerr)

			HandleResponseError(apierrors.NewInternalServerError("Database error").WithInternalError(err), rec, req)

			pgErr := utilities.NewPostgresError(err)
			if example.Code == "" {
				require.Nil(t, pgErr, example.Desc)

				var data HTTPError
				require.Equal(t, http.StatusInternalServerError, rec.Code, example.Desc)
				require.NoError(t, json.NewDecoder(rec.Body).Decode(&data), example.Desc)
				require.Equal(t, apierrors.ErrorCodeUnexpectedFailure, data.ErrorCode, example.Desc)
				require.Equal(t, "Database error", data.Message, example.Desc)
				continue
			}

			require.NotNil(t, pgErr, "%s: %T is not recognized as a Postgres error: %v", example.Desc, err, err)
			require.Equal(t, example.Code, pgErr.Code, example.Desc)
			require.Equal(t, example.HTTPStatus, pgErr.HttpStatusCode, example.Desc)
			require.Equal(t, example.Message, pgErr.Message, example.Desc)
			require.Equal(t, example.Detail, pgErr.Detail, example.Desc)
			require.Equal(t, example.Hint, pgErr.Hint, example.Desc)
			require.Equal(t, example.Code == "23505", pgErr.IsUniqueConstraintViolated(), example.Desc)

			// The response carries the Postgres error instead of the generic one.
			var data utilities.PostgresError
			require.Equal(t, example.HTTPStatus, rec.Code, example.Desc)
			require.NoError(t, json.NewDecoder(rec.Body).Decode(&data), example.Desc)
			require.Equal(t, example.Code, data.Code, example.Desc)
			require.Equal(t, example.Message, data.Message, example.Desc)
			require.Equal(t, example.Detail, data.Detail, example.Desc)
			require.Equal(t, example.Hint, data.Hint, example.Desc)
		}

		require.NoError(t, conn.Close())
	}
}

func TestDirectLegacyInternalErrorGeneratesRequestID(t *testing.T) {
	config := &conf.GlobalConfiguration{}
	config.API.RequestIDHeader = observability.RequestIDHeader
	handler := observability.AddRequestID(config)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		HandleResponseError(apierrors.NewInternalServerError("fixture failure"), w, r)
	}))

	for _, headers := range [][]string{nil, {".."}, {"id-a", "id-b"}} {
		req := httptest.NewRequest(http.MethodPost, "/token?grant_type=password", nil)
		for _, h := range headers {
			req.Header.Add(observability.RequestIDHeader, h)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		require.Equal(t, http.StatusInternalServerError, rec.Code)
		ids := rec.Header().Values(observability.RequestIDHeader)
		require.Len(t, ids, 1)
		id, err := uuid.FromString(ids[0])
		require.NoError(t, err)
		require.EqualValues(t, 4, id.Version())
		var body HTTPError
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		require.Equal(t, id.String(), body.ErrorID)
	}
}

func TestRecoverer(t *testing.T) {
	var logBuffer bytes.Buffer
	config, err := conf.LoadGlobal(apiTestConfig)
	require.NoError(t, err)
	require.NoError(t, observability.ConfigureLogging(&config.Logging))

	// logrus should write to the buffer so we can check if the logs are output correctly
	logrus.SetOutput(&logBuffer)
	panicHandler := recoverer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("test panic")
	}))

	w := httptest.NewRecorder()
	req, err := http.NewRequest(http.MethodPost, "http://example.com", nil)
	require.NoError(t, err)

	panicHandler.ServeHTTP(w, req)

	require.Equal(t, http.StatusInternalServerError, w.Code)

	var data HTTPError

	// panic should return an internal server error
	require.NoError(t, json.NewDecoder(w.Body).Decode(&data))
	require.Equal(t, apierrors.ErrorCodeUnexpectedFailure, data.ErrorCode)
	require.Equal(t, http.StatusInternalServerError, data.HTTPStatus)
	require.Equal(t, "Internal Server Error", data.Message)

	// panic should log the error message internally
	var logs map[string]interface{}
	require.NoError(t, json.NewDecoder(&logBuffer).Decode(&logs))
	require.Equal(t, "request panicked", logs["msg"])
	require.Equal(t, "test panic", logs["panic"])
	require.NotEmpty(t, logs["stack"])
}

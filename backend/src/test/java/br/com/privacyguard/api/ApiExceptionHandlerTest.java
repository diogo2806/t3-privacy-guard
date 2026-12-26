package br.com.privacyguard.api;

import static org.assertj.core.api.Assertions.assertThat;

import br.com.privacyguard.domain.InvalidRequestException;
import java.sql.SQLException;
import org.hibernate.exception.ConstraintViolationException;
import org.hibernate.exception.DataException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;

/** What each kind of failure becomes for the caller, and what is written to the log about it. */
@ExtendWith(OutputCaptureExtension.class)
class ApiExceptionHandlerTest {
    private static final String SECRET_LOOKING_DETAIL = "token=super-secret-value-1234567890 body={\"password\":\"hunter2\"}";

    private final ApiExceptionHandler handler = new ApiExceptionHandler();

    @Test
    void aMessageWrittenForTheCallerIsReturnedAndAnyOtherInvalidValueIsNot() {
        var named = handler.invalidRequest(new InvalidRequestException("requestId must start with a letter or digit"));
        assertThat(named.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(named.getBody().getDetail()).isEqualTo("requestId must start with a letter or digit");

        var internal = handler.invalidArgument(new IllegalArgumentException(SECRET_LOOKING_DETAIL));
        assertThat(internal.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(internal.getBody().getDetail()).isEqualTo("The request contains a value that is not accepted.");
    }

    @Test
    void aBrokenUniquenessRuleIsAConflictAndAValueTheColumnCannotHoldIsABadRequest() {
        var unique = handler.dataIntegrity(new DataIntegrityViolationException("could not execute statement",
            new ConstraintViolationException("duplicate", new SQLException(SECRET_LOOKING_DETAIL), "uk_incident_integration_external_event")));
        assertThat(unique.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(unique.getBody().getDetail()).isEqualTo("The request conflicts with data that is already stored.");

        var tooLong = handler.dataIntegrity(new DataIntegrityViolationException("could not execute statement",
            new DataException("value too long", new SQLException(SECRET_LOOKING_DETAIL))));
        assertThat(tooLong.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(tooLong.getBody().getDetail()).doesNotContain("super-secret");
    }

    @Test
    void aServerFailureIsLoggedWithItsTypeAndLocationButNeverWithItsMessage(CapturedOutput output) {
        var response = handler.unexpected(new IllegalStateException(SECRET_LOOKING_DETAIL, new java.io.IOException(SECRET_LOOKING_DETAIL)));

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(response.getBody().getDetail()).isEqualTo("The request could not be completed safely.");
        assertThat(output.getAll())
            .contains("Unexpected error answered with 500")
            .contains("java.lang.IllegalStateException <- java.io.IOException")
            .contains("ApiExceptionHandlerTest")
            .doesNotContain("super-secret-value").doesNotContain("hunter2");
    }
}

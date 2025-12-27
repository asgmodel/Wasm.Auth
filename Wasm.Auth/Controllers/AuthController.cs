#region 6. CONTROLLER

using Auth;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Swashbuckle.AspNetCore.Annotations;

[ApiController]
[Route("api/v1/auth")]
[Produces("application/json")]
public class AuthController : ControllerBase
{
    private readonly IAuthService _authService;
    private readonly ILogger<AuthController> _logger;

    public AuthController(IAuthService authService, ILogger<AuthController> logger)
    {
        _authService = authService;
        _logger = logger;
    }

    [HttpPost("register")]
    [SwaggerOperation(Summary = "Register new user", OperationId = "RegisterUser")]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status400BadRequest)]
    public async Task<ActionResult<AuthResponse>> Register([FromBody] RegisterRequest request)
    {
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

        var result = await _authService.RegisterAsync(request, ipAddress, userAgent);

        if (!result.Success)
            return BadRequest(new ErrorResponse { Message = result.Message });

        SetAuthCookies(result.Tokens);

        return CreatedAtAction(nameof(GetProfile), result);
    }

    [HttpPost("login")]
    [SwaggerOperation(Summary = "Login with email and password")]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status401Unauthorized)]
    public async Task<ActionResult<AuthResponse>> Login([FromBody] LoginRequest request)
    {
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

        var result = await _authService.LoginAsync(request, ipAddress, userAgent);

        if (!result.Success)
            return Unauthorized(new ErrorResponse { Message = result.Message });

        SetAuthCookies(result.Tokens);

        return Ok(result);
    }

    [HttpPost("google")]
    [SwaggerOperation(Summary = "Login with Google OAuth")]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status400BadRequest)]
    public async Task<ActionResult<AuthResponse>> GoogleLogin([FromBody] GoogleAuthRequest request)
    {
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

        var result = await _authService.GoogleLoginAsync(request, ipAddress, userAgent);

        if (!result.Success)
            return BadRequest(new ErrorResponse { Message = result.Message });

        SetAuthCookies(result.Tokens);

        return Ok(result);
    }

    [HttpPost("github")]
    [SwaggerOperation(Summary = "Login with GitHub OAuth")]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status400BadRequest)]
    public async Task<ActionResult<AuthResponse>> GitHubLogin([FromBody] GitHubAuthRequest request)
    {
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

        var result = await _authService.GitHubLoginAsync(request, ipAddress, userAgent);

        if (!result.Success)
            return BadRequest(new ErrorResponse { Message = result.Message });

        SetAuthCookies(result.Tokens);

        return Ok(result);
    }

    [HttpPost("refresh")]
    [SwaggerOperation(Summary = "Refresh access token")]
    [ProducesResponseType(typeof(TokenResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status401Unauthorized)]
    public async Task<ActionResult<TokenResponse>> RefreshToken([FromBody] RefreshTokenRequest request)
    {
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();

        var result = await _authService.RefreshTokenAsync(request.RefreshToken, ipAddress, userAgent);

        if (string.IsNullOrEmpty(result.AccessToken))
            return Unauthorized(new ErrorResponse { Message = "Invalid refresh token" });

        SetAuthCookies(result);

        return Ok(result);
    }

    [HttpPost("logout")]
    [Authorize]
    [SwaggerOperation(Summary = "Logout user")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<IActionResult> Logout()
    {
        var refreshToken = Request.Cookies["refresh_token"];

        if (!string.IsNullOrEmpty(refreshToken))
        {
            await _authService.LogoutAsync(refreshToken);
        }

        ClearAuthCookies();

        return Ok(new { Message = "Logged out successfully" });
    }

    [HttpPost("email/verify")]
    [Authorize]
    [SwaggerOperation(Summary = "Verify email with code")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> VerifyEmail([FromBody] VerifyEmailRequest request)
    {
        var userId = GetUserIdFromToken();
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();

        var result = await _authService.VerifyEmailAsync(userId, request.Code, ipAddress);

        if (!result)
            return BadRequest(new ErrorResponse { Message = "Invalid verification code" });

        return Ok(new { Message = "Email verified successfully" });
    }

    [HttpGet("profile")]
    [Authorize]
    [SwaggerOperation(Summary = "Get current user profile")]
    [ProducesResponseType(typeof(UserProfile), StatusCodes.Status200OK)]
    public async Task<ActionResult<UserProfile>> GetProfile()
    {
        var userId = GetUserIdFromToken();
        var profile = await _authService.GetUserProfileAsync(userId);

        return Ok(profile);
    }

    [HttpGet("2fa/setup")]
    [Authorize]
    [SwaggerOperation(Summary = "Generate 2FA setup")]
    [ProducesResponseType(typeof(TwoFactorSetup), StatusCodes.Status200OK)]
    public async Task<ActionResult<TwoFactorSetup>> Get2FASetup()
    {
        var userId = GetUserIdFromToken();
        var setup = await _authService.Generate2FASetupAsync(userId);

        return Ok(setup);
    }

    [HttpPost("2fa/enable")]
    [Authorize]
    [SwaggerOperation(Summary = "Enable 2FA")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> Enable2FA([FromBody] Enable2FARequest request)
    {
        var userId = GetUserIdFromToken();
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();

        var result = await _authService.Enable2FAAsync(userId, request.Code, ipAddress);

        if (!result.Success)
            return BadRequest(new ErrorResponse { Message = result.Message });

        return Ok(new
        {
            Message = "2FA enabled successfully",
            RecoveryCodes = result.RecoveryCodes
        });
    }

    [HttpPut("profile")]
    [Authorize]
    [SwaggerOperation(Summary = "Update user profile")]
    [ProducesResponseType(typeof(UserProfile), StatusCodes.Status200OK)]
    public async Task<ActionResult<UserProfile>> UpdateProfile([FromBody] UpdateProfileRequest request)
    {
        var userId = GetUserIdFromToken();
        var profile = await _authService.UpdateUserProfileAsync(userId, request);

        return Ok(profile);
    }

    private Guid GetUserIdFromToken()
    {
        var userIdClaim = User.FindFirst("sub")?.Value;
        if (Guid.TryParse(userIdClaim, out var userId))
            return userId;

        throw new UnauthorizedAccessException("Invalid user ID in token");
    }

    private void SetAuthCookies(TokenResponse tokens)
    {
        var cookieOptions = new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Expires = DateTime.UtcNow.AddDays(7)
        };

        Response.Cookies.Append("access_token", tokens.AccessToken, cookieOptions);
        Response.Cookies.Append("refresh_token", tokens.RefreshToken, cookieOptions);
    }

    private void ClearAuthCookies()
    {
        Response.Cookies.Delete("access_token");
        Response.Cookies.Delete("refresh_token");
    }
}

#endregion
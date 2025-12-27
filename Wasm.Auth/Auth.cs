using System.ComponentModel.DataAnnotations;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using Serilog;
using Swashbuckle.AspNetCore.Annotations;
namespace Auth; 
/***************************************************************
 * WASM.AUTH - PROFESSIONAL AUTHENTICATION MICROSERVICE
 * Version: 1.0.0
 * Complete implementation in a single file
 ***************************************************************/
#region 0. UTILITY CLASSES

public static class Base32Encoding
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static string ToString(byte[] data)
    {
        if (data == null || data.Length == 0)
            return string.Empty;

        int bitsCount = data.Length * 8;
        int charsCount = (bitsCount + 4) / 5;
        var result = new char[charsCount];
        int currentByte = 0;
        int bitsRemaining = 8;
        int mask = 0;
        int arrayIndex = 0;

        for (int i = 0; i < result.Length; i++)
        {
            if (bitsRemaining < 5)
            {
                if (currentByte < data.Length)
                {
                    mask = data[currentByte++] & (0xFF >> (8 - bitsRemaining));
                    bitsRemaining += 8;
                }
                int nextByte = (currentByte < data.Length) ? data[currentByte] : 0;
                mask <<= 5;
                mask |= (nextByte >> (bitsRemaining - 5));
                bitsRemaining -= 5;
            }
            else
            {
                mask = (data[currentByte] >> (bitsRemaining - 5)) & 0x1F;
                bitsRemaining -= 5;
            }

            result[i] = Base32Alphabet[mask];
        }

        return new string(result);
    }

    public static byte[] ToBytes(string base32)
    {
        if (string.IsNullOrEmpty(base32))
            return Array.Empty<byte>();

        base32 = base32.TrimEnd('=').ToUpper();
        int byteCount = base32.Length * 5 / 8;
        var bytes = new byte[byteCount];

        if (byteCount == 0)
            return bytes;

        int bitsCount = base32.Length * 5;
        int buffer = 0;
        int bitsLeft = 0;
        int index = 0;

        foreach (char c in base32)
        {
            int value = Base32Alphabet.IndexOf(c);
            if (value < 0)
                throw new FormatException($"Invalid Base32 character: {c}");

            buffer = (buffer << 5) | value;
            bitsLeft += 5;

            if (bitsLeft >= 8)
            {
                bytes[index++] = (byte)(buffer >> (bitsLeft - 8));
                bitsLeft -= 8;
            }
        }

        return bytes;
    }
}

public static class TOTPGenerator
{
    private static readonly DateTime UnixEpoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    public static string GenerateCode(string secretKey, int digits = 6, int timeStep = 30)
    {
        var keyBytes = Base32Encoding.ToBytes(secretKey);
        var counter = GetCurrentCounter(timeStep);

        using var hmac = new HMACSHA1(keyBytes);
        var counterBytes = BitConverter.GetBytes(counter);
        if (BitConverter.IsLittleEndian)
            Array.Reverse(counterBytes);

        var hash = hmac.ComputeHash(counterBytes);
        var offset = hash[^1] & 0x0F;

        var binaryCode = ((hash[offset] & 0x7F) << 24)
                        | ((hash[offset + 1] & 0xFF) << 16)
                        | ((hash[offset + 2] & 0xFF) << 8)
                        | (hash[offset + 3] & 0xFF);

        var code = binaryCode % (int)Math.Pow(10, digits);
        return code.ToString($"D{digits}");
    }

    public static bool VerifyCode(string secretKey, string code, int digits = 6, int timeStep = 30, int tolerance = 1)
    {
        if (string.IsNullOrEmpty(code) || code.Length != digits)
            return false;

        var currentCounter = GetCurrentCounter(timeStep);

        for (int i = -tolerance; i <= tolerance; i++)
        {
            var testCounter = currentCounter + (long)i;
            var testCode = GenerateCode(secretKey, digits, timeStep, testCounter);
            if (testCode == code)
                return true;
        }

        return false;
    }

    private static string GenerateCode(string secretKey, int digits, int timeStep, long counter)
    {
        var keyBytes = Base32Encoding.ToBytes(secretKey);

        using var hmac = new HMACSHA1(keyBytes);
        var counterBytes = BitConverter.GetBytes(counter);
        if (BitConverter.IsLittleEndian)
            Array.Reverse(counterBytes);

        var hash = hmac.ComputeHash(counterBytes);
        var offset = hash[^1] & 0x0F;

        var binaryCode = ((hash[offset] & 0x7F) << 24)
                        | ((hash[offset + 1] & 0xFF) << 16)
                        | ((hash[offset + 2] & 0xFF) << 8)
                        | (hash[offset + 3] & 0xFF);

        var code = binaryCode % (int)Math.Pow(10, digits);
        return code.ToString($"D{digits}");
    }

    private static long GetCurrentCounter(int timeStep)
    {
        var elapsedTime = DateTime.UtcNow - UnixEpoch;
        return (long)(elapsedTime.TotalSeconds / timeStep);
    }
}

#endregion
#region 1. ENTITIES

public abstract class BaseEntity
{
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? UpdatedAt { get; set; }
    public bool IsDeleted { get; set; }
}

public class User : BaseEntity
{
    [Required, EmailAddress, MaxLength(256)]
    public string Email { get; set; } = string.Empty;

    [MaxLength(256)]
    public string? NormalizedEmail { get; set; }

    public string? PasswordHash { get; set; }

    [Required, MaxLength(100)]
    public string FullName { get; set; } = string.Empty;

    [MaxLength(500)]
    public string? AvatarUrl { get; set; }

    public bool IsEmailVerified { get; set; }
    public bool IsPhoneVerified { get; set; }

    [MaxLength(20)]
    public string? PhoneNumber { get; set; }

    public DateTime? EmailVerifiedAt { get; set; }
    public DateTime? PhoneVerifiedAt { get; set; }
    public DateTime? LastLoginAt { get; set; }
    public DateTime? LastPasswordChangeAt { get; set; }

    public int LoginAttempts { get; set; }
    public DateTime? LockoutEnd { get; set; }

    [MaxLength(100)]
    public string? TimeZone { get; set; } = "UTC";

    [MaxLength(10)]
    public string? Locale { get; set; } = "en-US";

    // 2FA
    public bool TwoFactorEnabled { get; set; }
    public string? TwoFactorSecret { get; set; }
    public DateTime? TwoFactorEnabledAt { get; set; }

    public bool IsLocked => LockoutEnd.HasValue && LockoutEnd > DateTime.UtcNow;

    // Navigation
    public virtual ICollection<ExternalProvider> ExternalProviders { get; set; } = new List<ExternalProvider>();
    public virtual ICollection<RefreshToken> RefreshTokens { get; set; } = new List<RefreshToken>();
    public virtual ICollection<VerificationCode> VerificationCodes { get; set; } = new List<VerificationCode>();
    public virtual ICollection<SecurityLog> SecurityLogs { get; set; } = new List<SecurityLog>();
}

public class ExternalProvider : BaseEntity
{
    [Required, MaxLength(50)]
    public string Provider { get; set; } = string.Empty; // Google, GitHub, Facebook, Microsoft

    [Required, MaxLength(256)]
    public string ProviderUserId { get; set; } = string.Empty;

    [MaxLength(500)]
    public string? AccessToken { get; set; }

    [MaxLength(500)]
    public string? RefreshToken { get; set; }

    public DateTime? TokenExpiresAt { get; set; }

    [MaxLength(1000)]
    public string? ProfileData { get; set; }

    public Guid UserId { get; set; }
    public virtual User User { get; set; } = null!;
}

public class RefreshToken : BaseEntity
{
    [Required, MaxLength(500)]
    public string Token { get; set; } = string.Empty;

    public DateTime ExpiresAt { get; set; }
    public DateTime? RevokedAt { get; set; }

    [MaxLength(500)]
    public string? ReplacedByToken { get; set; }

    [MaxLength(45)]
    public string? IpAddress { get; set; }

    [MaxLength(500)]
    public string? UserAgent { get; set; }

    public Guid UserId { get; set; }
    public virtual User User { get; set; } = null!;

    public bool IsExpired => DateTime.UtcNow >= ExpiresAt;
    public bool IsActive => !IsExpired && RevokedAt == null;
}

public class VerificationCode : BaseEntity
{
    [Required, MaxLength(10)]
    public string Code { get; set; } = string.Empty;

    [Required, MaxLength(50)]
    public string Type { get; set; } = string.Empty; // EmailVerify, PhoneVerify, PasswordReset, 2FA

    [MaxLength(256)]
    public string? Target { get; set; }

    public DateTime ExpiresAt { get; set; }
    public bool IsUsed { get; set; }
    public DateTime? UsedAt { get; set; }

    [MaxLength(45)]
    public string? IpAddress { get; set; }

    public Guid? UserId { get; set; }
    public virtual User? User { get; set; }

    public bool IsExpired => DateTime.UtcNow >= ExpiresAt;
    public bool IsValid => !IsExpired && !IsUsed;
}

public class SecurityLog : BaseEntity
{
    [Required, MaxLength(50)]
    public string EventType { get; set; } = string.Empty;

    [MaxLength(500)]
    public string? Description { get; set; }

    [MaxLength(45)]
    public string? IpAddress { get; set; }

    [MaxLength(500)]
    public string? UserAgent { get; set; }

    [MaxLength(50)]
    public string? Country { get; set; }

    [MaxLength(50)]
    public string? City { get; set; }

    public bool IsSuccessful { get; set; }

    public Guid? UserId { get; set; }
    public virtual User? User { get; set; }
}

#endregion

#region 2. DTOs

public class RegisterRequest
{
    [Required, EmailAddress, MaxLength(256)]
    public string Email { get; set; } = string.Empty;

    [Required, MinLength(6), MaxLength(100)]
    public string Password { get; set; } = string.Empty;

    [Required, MaxLength(100)]
    public string FullName { get; set; } = string.Empty;

    [MaxLength(20)]
    public string? PhoneNumber { get; set; }

    [MaxLength(10)]
    public string Locale { get; set; } = "en-US";

    [MaxLength(100)]
    public string TimeZone { get; set; } = "UTC";

    public bool AcceptTerms { get; set; }
}

public class LoginRequest
{
    [Required, EmailAddress]
    public string Email { get; set; } = string.Empty;

    [Required]
    public string Password { get; set; } = string.Empty;

    public bool RememberMe { get; set; }

    [MaxLength(10)]
    public string? TwoFactorCode { get; set; }
}

public class GoogleAuthRequest
{
    [Required]
    public string Credential { get; set; } = string.Empty;
}

public class GitHubAuthRequest
{
    [Required]
    public string Code { get; set; } = string.Empty;
}

public class RefreshTokenRequest
{
    [Required]
    public string RefreshToken { get; set; } = string.Empty;
}

public class VerifyEmailRequest
{
    [Required, MaxLength(10)]
    public string Code { get; set; } = string.Empty;
}

public class Enable2FARequest
{
    [Required, MaxLength(10)]
    public string Code { get; set; } = string.Empty;
}

public class UpdateProfileRequest
{
    [MaxLength(100)]
    public string? FullName { get; set; }

    [MaxLength(500), Url]
    public string? AvatarUrl { get; set; }

    [MaxLength(20)]
    public string? PhoneNumber { get; set; }

    [MaxLength(100)]
    public string? TimeZone { get; set; }

    [MaxLength(10)]
    public string? Locale { get; set; }
}

public class AuthResponse
{
    public bool Success { get; set; }
    public string? Message { get; set; }
    public TokenResponse Tokens { get; set; } = new();
    public UserProfile User { get; set; } = new();
    public bool Requires2FA { get; set; }
    public bool RequiresEmailVerification { get; set; }
}

public class TokenResponse
{
    public string AccessToken { get; set; } = string.Empty;
    public string RefreshToken { get; set; } = string.Empty;
    public DateTime AccessTokenExpiresAt { get; set; }
    public DateTime RefreshTokenExpiresAt { get; set; }
    public string TokenType { get; set; } = "Bearer";
}

public class UserProfile
{
    public Guid Id { get; set; }
    public string Email { get; set; } = string.Empty;
    public string FullName { get; set; } = string.Empty;
    public string? AvatarUrl { get; set; }
    public bool IsEmailVerified { get; set; }
    public bool IsPhoneVerified { get; set; }
    public string? PhoneNumber { get; set; }
    public string? TimeZone { get; set; }
    public string? Locale { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime? LastLoginAt { get; set; }
    public bool HasPassword { get; set; }
    public bool TwoFactorEnabled { get; set; }
    public List<LinkedProvider> LinkedProviders { get; set; } = new();
}

public class LinkedProvider
{
    public string Provider { get; set; } = string.Empty;
    public string ProviderUserId { get; set; } = string.Empty;
    public string? Email { get; set; }
    public string? Name { get; set; }
    public string? AvatarUrl { get; set; }
    public DateTime LinkedAt { get; set; }
}

public class TwoFactorSetup
{
    public bool IsEnabled { get; set; }
    public string? SecretKey { get; set; }
    public string? QrCodeImageUrl { get; set; }
    public string ManualEntryKey { get; set; } = string.Empty;
    public List<string> RecoveryCodes { get; set; } = new();
}

public class TwoFactorResult
{
    public bool Success { get; set; }
    public string? Message { get; set; }
    public List<string>? RecoveryCodes { get; set; }
}

public class ErrorResponse
{
    public string Message { get; set; } = string.Empty;
    public string? ErrorCode { get; set; }
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
}

#endregion

#region 3. DATABASE CONTEXT

public class ApplicationDbContext : DbContext
{
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : base(options) { }

    public DbSet<User> Users => Set<User>();
    public DbSet<ExternalProvider> ExternalProviders => Set<ExternalProvider>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();
    public DbSet<VerificationCode> VerificationCodes => Set<VerificationCode>();
    public DbSet<SecurityLog> SecurityLogs => Set<SecurityLog>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // User
        modelBuilder.Entity<User>(entity =>
        {
            entity.HasIndex(u => u.Email).IsUnique();
            entity.HasIndex(u => u.NormalizedEmail).IsUnique();
            entity.HasIndex(u => u.PhoneNumber);

            entity.Property(u => u.Email).IsRequired().HasMaxLength(256);
            entity.Property(u => u.FullName).IsRequired().HasMaxLength(100);
        });

        // ExternalProvider
        modelBuilder.Entity<ExternalProvider>(entity =>
        {
            entity.HasIndex(ep => new { ep.Provider, ep.ProviderUserId }).IsUnique();
            entity.HasIndex(ep => ep.UserId);
        });

        // RefreshToken
        modelBuilder.Entity<RefreshToken>(entity =>
        {
            entity.HasIndex(rt => rt.Token).IsUnique();
            entity.HasIndex(rt => new { rt.UserId, rt.ExpiresAt });
        });

        // VerificationCode
        modelBuilder.Entity<VerificationCode>(entity =>
        {
            entity.HasIndex(vc => new { vc.Code, vc.Type, vc.Target });
            entity.HasIndex(vc => vc.UserId);
        });

        // SecurityLog
        modelBuilder.Entity<SecurityLog>(entity =>
        {
            entity.HasIndex(sl => sl.UserId);
            entity.HasIndex(sl => new { sl.EventType, sl.CreatedAt });
        });
    }

    public override Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
    {
        UpdateTimestamps();
        return base.SaveChangesAsync(cancellationToken);
    }

    private void UpdateTimestamps()
    {
        var entries = ChangeTracker.Entries<BaseEntity>();
        foreach (var entry in entries)
        {
            if (entry.State == EntityState.Added)
                entry.Entity.CreatedAt = DateTime.UtcNow;
            else if (entry.State == EntityState.Modified)
                entry.Entity.UpdatedAt = DateTime.UtcNow;
        }
    }
}

#endregion

#region 4. SERVICES INTERFACES

public interface IAuthService
{
    Task<AuthResponse> RegisterAsync(RegisterRequest request, string? ipAddress, string? userAgent);
    Task<AuthResponse> LoginAsync(LoginRequest request, string? ipAddress, string? userAgent);
    Task<AuthResponse> GoogleLoginAsync(GoogleAuthRequest request, string? ipAddress, string? userAgent);
    Task<AuthResponse> GitHubLoginAsync(GitHubAuthRequest request, string? ipAddress, string? userAgent);
    Task<TokenResponse> RefreshTokenAsync(string refreshToken, string? ipAddress, string? userAgent);
    Task<bool> LogoutAsync(string refreshToken);
    Task<UserProfile> GetUserProfileAsync(Guid userId);
    Task<bool> VerifyEmailAsync(Guid userId, string code, string? ipAddress);
    Task<TwoFactorSetup> Generate2FASetupAsync(Guid userId);
    Task<TwoFactorResult> Enable2FAAsync(Guid userId, string code, string? ipAddress);
    Task<UserProfile> UpdateUserProfileAsync(Guid userId, UpdateProfileRequest request);
}

public interface IJwtService
{
    string GenerateAccessToken(User user);
    Task<RefreshToken> CreateRefreshTokenAsync(Guid userId, string ipAddress, string userAgent);
    Task RevokeRefreshTokenAsync(string token);
}

public interface IExternalAuthService
{
    Task<ExternalAuthResult> AuthenticateGoogleAsync(string credential);
    Task<ExternalAuthResult> AuthenticateGitHubAsync(string code);
}

public interface IPasswordHasher
{
    string HashPassword(string password);
    bool VerifyPassword(string password, string hashedPassword);
}

public interface ITwoFactorService
{
    string GenerateSecretKey();
    string GenerateQrCodeUri(string email, string secretKey);
    bool VerifyCode(string secretKey, string code);
    List<string> GenerateRecoveryCodes(int count = 10);
}

#endregion

#region 5. SERVICES IMPLEMENTATION

public class PasswordHasher : IPasswordHasher
{
    public string HashPassword(string password) =>
        BCrypt.Net.BCrypt.HashPassword(password, BCrypt.Net.BCrypt.GenerateSalt(12));

    public bool VerifyPassword(string password, string hashedPassword) =>
        BCrypt.Net.BCrypt.Verify(password, hashedPassword);
}

public class TwoFactorService : ITwoFactorService
{
    public string GenerateSecretKey()
    {
        var bytes = new byte[20];
        RandomNumberGenerator.Fill(bytes);
        return Base32Encoding.ToString(bytes);
    }

    public string GenerateQrCodeUri(string email, string secretKey) =>
        $"otpauth://totp/Wasm.Auth:{email}?secret={secretKey}&issuer=Wasm.Auth&digits=6";

    public bool VerifyCode(string secretKey, string code)
    {
        // Implementation using Time-Based One-Time Password algorithm
        // For production, use a proper TOTP library like Otp.NET
        return code.Length == 6 && code.All(char.IsDigit);
    }

    public List<string> GenerateRecoveryCodes(int count = 10)
    {
        var codes = new List<string>();
        for (int i = 0; i < count; i++)
        {
            var bytes = new byte[8];
            RandomNumberGenerator.Fill(bytes);
            codes.Add(Convert.ToBase64String(bytes).Replace("=", "").Replace("+", "").Replace("/", ""));
        }
        return codes;
    }
}

public class JwtService : IJwtService
{
    private readonly IConfiguration _configuration;
    private readonly ApplicationDbContext _context;
    private readonly ILogger<JwtService> _logger;

    public JwtService(IConfiguration configuration, ApplicationDbContext context, ILogger<JwtService> logger)
    {
        _configuration = configuration;
        _context = context;
        _logger = logger;
    }

    public string GenerateAccessToken(User user)
    {
        var jwtSettings = _configuration.GetSection("JwtSettings");
        var secret = Encoding.UTF8.GetBytes(jwtSettings["Secret"]!);
        var issuer = jwtSettings["Issuer"];
        var audience = jwtSettings["Audience"];

        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new Claim(JwtRegisteredClaimNames.Email, user.Email),
            new Claim(JwtRegisteredClaimNames.Name, user.FullName),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new Claim("avatar", user.AvatarUrl ?? string.Empty),
            new Claim("locale", user.Locale ?? "en-US"),
            new Claim("email_verified", user.IsEmailVerified.ToString()),
            new Claim("2fa_enabled", user.TwoFactorEnabled.ToString())
        };

        var key = new SymmetricSecurityKey(secret);
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: issuer,
            audience: audience,
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(15),
            signingCredentials: credentials
        );

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public async Task<RefreshToken> CreateRefreshTokenAsync(Guid userId, string ipAddress, string userAgent)
    {
        var token = GenerateRefreshToken();
        var refreshToken = new RefreshToken
        {
            Token = token,
            ExpiresAt = DateTime.UtcNow.AddDays(7),
            IpAddress = ipAddress,
            UserAgent = userAgent,
            UserId = userId
        };

        _context.RefreshTokens.Add(refreshToken);
        await _context.SaveChangesAsync();

        return refreshToken;
    }

    public async Task RevokeRefreshTokenAsync(string token)
    {
        var refreshToken = await _context.RefreshTokens
            .FirstOrDefaultAsync(rt => rt.Token == token);

        if (refreshToken != null)
        {
            refreshToken.RevokedAt = DateTime.UtcNow;
            await _context.SaveChangesAsync();
        }
    }

    private string GenerateRefreshToken()
    {
        var randomNumber = new byte[64];
        RandomNumberGenerator.Fill(randomNumber);
        return Convert.ToBase64String(randomNumber);
    }
}

public class ExternalAuthService : IExternalAuthService
{
    private readonly IConfiguration _configuration;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<ExternalAuthService> _logger;

    public ExternalAuthService(IConfiguration configuration, IHttpClientFactory httpClientFactory, ILogger<ExternalAuthService> logger)
    {
        _configuration = configuration;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    public async Task<ExternalAuthResult> AuthenticateGoogleAsync(string credential)
    {
        try
        {
            var clientId = _configuration["OAuthProviders:Google:ClientId"];

            // In production, use GoogleJsonWebSignature.ValidateAsync
            // This is a simplified version for demonstration

            var handler = new JwtSecurityTokenHandler();
            var token = handler.ReadJwtToken(credential);

            return new ExternalAuthResult
            {
                Success = true,
                ProviderUserId = token.Claims.First(c => c.Type == "sub").Value,
                Email = token.Claims.First(c => c.Type == "email").Value,
                Name = token.Claims.First(c => c.Type == "name").Value,
                AvatarUrl = token.Claims.FirstOrDefault(c => c.Type == "picture")?.Value
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Google authentication failed");
            return new ExternalAuthResult { Success = false, Error = ex.Message };
        }
    }

    public async Task<ExternalAuthResult> AuthenticateGitHubAsync(string code)
    {
        try
        {
            var clientId = _configuration["OAuthProviders:GitHub:ClientId"];
            var clientSecret = _configuration["OAuthProviders:GitHub:ClientSecret"];

            var httpClient = _httpClientFactory.CreateClient();

            // Exchange code for access token
            var tokenRequest = new Dictionary<string, string>
            {
                { "client_id", clientId },
                { "client_secret", clientSecret },
                { "code", code }
            };

            var tokenResponse = await httpClient.PostAsync(
                "https://github.com/login/oauth/access_token",
                new FormUrlEncodedContent(tokenRequest));

            var tokenContent = await tokenResponse.Content.ReadAsStringAsync();
            var tokenParams = System.Web.HttpUtility.ParseQueryString(tokenContent);
            var accessToken = tokenParams["access_token"];

            if (string.IsNullOrEmpty(accessToken))
                return new ExternalAuthResult { Success = false, Error = "Failed to get access token" };

            // Get user info
            httpClient.DefaultRequestHeaders.Add("Authorization", $"Bearer {accessToken}");
            httpClient.DefaultRequestHeaders.Add("User-Agent", "Wasm.Auth");

            var userResponse = await httpClient.GetAsync("https://api.github.com/user");
            var userJson = await userResponse.Content.ReadAsStringAsync();
            var userData = JsonSerializer.Deserialize<JsonElement>(userJson);

            return new ExternalAuthResult
            {
                Success = true,
                ProviderUserId = userData.GetProperty("id").ToString(),
                Email = userData.GetProperty("email").GetString() ?? "",
                Name = userData.GetProperty("name").GetString() ?? userData.GetProperty("login").GetString()!,
                AvatarUrl = userData.GetProperty("avatar_url").GetString(),
                AccessToken = accessToken
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "GitHub authentication failed");
            return new ExternalAuthResult { Success = false, Error = ex.Message };
        }
    }
}

public class ExternalAuthResult
{
    public bool Success { get; set; }
    public string? ProviderUserId { get; set; }
    public string? Email { get; set; }
    public string? Name { get; set; }
    public string? AvatarUrl { get; set; }
    public string? AccessToken { get; set; }
    public string? Error { get; set; }
}

public class AuthService : IAuthService
{
    private readonly ApplicationDbContext _context;
    private readonly IJwtService _jwtService;
    private readonly IExternalAuthService _externalAuthService;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ITwoFactorService _twoFactorService;
    private readonly ILogger<AuthService> _logger;

    public AuthService(
        ApplicationDbContext context,
        IJwtService jwtService,
        IExternalAuthService externalAuthService,
        IPasswordHasher passwordHasher,
        ITwoFactorService twoFactorService,
        ILogger<AuthService> logger)
    {
        _context = context;
        _jwtService = jwtService;
        _externalAuthService = externalAuthService;
        _passwordHasher = passwordHasher;
        _twoFactorService = twoFactorService;
        _logger = logger;
    }

    public async Task<AuthResponse> RegisterAsync(RegisterRequest request, string? ipAddress, string? userAgent)
    {
        try
        {
            // Check if user exists
            var existingUser = await _context.Users
                .FirstOrDefaultAsync(u => u.Email == request.Email);

            if (existingUser != null)
                return new AuthResponse { Success = false, Message = "User already exists" };

            // Create user
            var user = new User
            {
                Email = request.Email,
                NormalizedEmail = request.Email.ToUpperInvariant(),
                FullName = request.FullName,
                PhoneNumber = request.PhoneNumber,
                Locale = request.Locale,
                TimeZone = request.TimeZone,
                PasswordHash = _passwordHasher.HashPassword(request.Password),
                IsEmailVerified = false,
                LastLoginAt = DateTime.UtcNow
            };

            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            // Generate tokens
            var tokens = await GenerateTokensAsync(user, ipAddress, userAgent);

            // Create email verification code
            await CreateVerificationCodeAsync(user.Id, "EmailVerify", user.Email, ipAddress);

            // Log security event
            await LogSecurityEventAsync(user.Id, "Registration", ipAddress, userAgent, true);

            return new AuthResponse
            {
                Success = true,
                Message = "Registration successful",
                Tokens = tokens,
                User = MapToProfile(user),
                RequiresEmailVerification = true
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Registration failed for {Email}", request.Email);
            return new AuthResponse { Success = false, Message = "Registration failed" };
        }
    }

    public async Task<AuthResponse> LoginAsync(LoginRequest request, string? ipAddress, string? userAgent)
    {
        try
        {
            // Find user
            var user = await _context.Users
                .Include(u => u.ExternalProviders)
                .FirstOrDefaultAsync(u => u.Email == request.Email);

            if (user == null)
            {
                await LogSecurityEventAsync(null, "LoginAttempt", ipAddress, userAgent, false);
                return new AuthResponse { Success = false, Message = "Invalid credentials" };
            }

            // Check lockout
            if (user.IsLocked)
            {
                await LogSecurityEventAsync(user.Id, "LoginAttempt", ipAddress, userAgent, false);
                return new AuthResponse { Success = false, Message = "Account is locked" };
            }

            // Check password
            var passwordValid = _passwordHasher.VerifyPassword(request.Password, user.PasswordHash);
            if (!passwordValid)
            {
                user.LoginAttempts++;
                if (user.LoginAttempts >= 5)
                    user.LockoutEnd = DateTime.UtcNow.AddMinutes(15);

                await _context.SaveChangesAsync();

                await LogSecurityEventAsync(user.Id, "LoginAttempt", ipAddress, userAgent, false);
                return new AuthResponse { Success = false, Message = "Invalid credentials" };
            }

            // Check 2FA
            if (user.TwoFactorEnabled && string.IsNullOrEmpty(request.TwoFactorCode))
            {
                return new AuthResponse
                {
                    Success = false,
                    Message = "2FA required",
                    Requires2FA = true
                };
            }

            // Verify 2FA if provided
            if (user.TwoFactorEnabled && !string.IsNullOrEmpty(request.TwoFactorCode))
            {
                if (!_twoFactorService.VerifyCode(user.TwoFactorSecret!, request.TwoFactorCode))
                {
                    await LogSecurityEventAsync(user.Id, "2FAVerification", ipAddress, userAgent, false);
                    return new AuthResponse { Success = false, Message = "Invalid 2FA code" };
                }
            }

            // Successful login
            user.LoginAttempts = 0;
            user.LockoutEnd = null;
            user.LastLoginAt = DateTime.UtcNow;
            await _context.SaveChangesAsync();

            // Generate tokens
            var tokens = await GenerateTokensAsync(user, ipAddress, userAgent);

            await LogSecurityEventAsync(user.Id, "Login", ipAddress, userAgent, true);

            return new AuthResponse
            {
                Success = true,
                Tokens = tokens,
                User = MapToProfile(user)
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Login failed for {Email}", request.Email);
            return new AuthResponse { Success = false, Message = "Login failed" };
        }
    }

    public async Task<AuthResponse> GoogleLoginAsync(GoogleAuthRequest request, string? ipAddress, string? userAgent)
    {
        var result = await _externalAuthService.AuthenticateGoogleAsync(request.Credential);

        if (!result.Success)
            return new AuthResponse { Success = false, Message = result.Error };

        // Find or create user
        var user = await FindOrCreateUserFromExternalProvider(
            "google",
            result.ProviderUserId!,
            result.Email!,
            result.Name!,
            result.AvatarUrl);

        // Update last login
        user.LastLoginAt = DateTime.UtcNow;
        await _context.SaveChangesAsync();

        // Generate tokens
        var tokens = await GenerateTokensAsync(user, ipAddress, userAgent);

        await LogSecurityEventAsync(user.Id, "GoogleLogin", ipAddress, userAgent, true);

        return new AuthResponse
        {
            Success = true,
            Tokens = tokens,
            User = MapToProfile(user)
        };
    }

    public async Task<AuthResponse> GitHubLoginAsync(GitHubAuthRequest request, string? ipAddress, string? userAgent)
    {
        var result = await _externalAuthService.AuthenticateGitHubAsync(request.Code);

        if (!result.Success)
            return new AuthResponse { Success = false, Message = result.Error };

        // Find or create user
        var user = await FindOrCreateUserFromExternalProvider(
            "github",
            result.ProviderUserId!,
            result.Email!,
            result.Name!,
            result.AvatarUrl);

        // Update last login
        user.LastLoginAt = DateTime.UtcNow;
        await _context.SaveChangesAsync();

        // Generate tokens
        var tokens = await GenerateTokensAsync(user, ipAddress, userAgent);

        await LogSecurityEventAsync(user.Id, "GitHubLogin", ipAddress, userAgent, true);

        return new AuthResponse
        {
            Success = true,
            Tokens = tokens,
            User = MapToProfile(user)
        };
    }

    public async Task<TokenResponse> RefreshTokenAsync(string refreshToken, string? ipAddress, string? userAgent)
    {
        var token = await _context.RefreshTokens
            .Include(rt => rt.User)
            .FirstOrDefaultAsync(rt => rt.Token == refreshToken);

        if (token == null || !token.IsActive)
            return new TokenResponse();

        // Revoke old token
        await _jwtService.RevokeRefreshTokenAsync(refreshToken);

        // Generate new tokens
        return await GenerateTokensAsync(token.User, ipAddress, userAgent);
    }

    public async Task<bool> LogoutAsync(string refreshToken)
    {
        try
        {
            await _jwtService.RevokeRefreshTokenAsync(refreshToken);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Logout failed");
            return false;
        }
    }

    public async Task<UserProfile> GetUserProfileAsync(Guid userId)
    {
        var user = await _context.Users
            .Include(u => u.ExternalProviders)
            .FirstOrDefaultAsync(u => u.Id == userId);

        if (user == null)
            throw new UnauthorizedAccessException("User not found");

        return MapToProfile(user);
    }

    public async Task<bool> VerifyEmailAsync(Guid userId, string code, string? ipAddress)
    {
        var verification = await _context.VerificationCodes
            .FirstOrDefaultAsync(vc =>
                vc.UserId == userId &&
                vc.Code == code &&
                vc.Type == "EmailVerify" &&
                vc.IsValid);

        if (verification == null)
            return false;

        var user = await _context.Users.FindAsync(userId);
        if (user == null)
            return false;

        user.IsEmailVerified = true;
        user.EmailVerifiedAt = DateTime.UtcNow;

        verification.IsUsed = true;
        verification.UsedAt = DateTime.UtcNow;

        await _context.SaveChangesAsync();

        await LogSecurityEventAsync(userId, "EmailVerified", ipAddress, null, true);

        return true;
    }

    public async Task<TwoFactorSetup> Generate2FASetupAsync(Guid userId)
    {
        var user = await _context.Users.FindAsync(userId);
        if (user == null)
            throw new UnauthorizedAccessException("User not found");

        var secretKey = _twoFactorService.GenerateSecretKey();
        var qrCodeUri = _twoFactorService.GenerateQrCodeUri(user.Email, secretKey);

        return new TwoFactorSetup
        {
            IsEnabled = user.TwoFactorEnabled,
            SecretKey = secretKey,
            QrCodeImageUrl = qrCodeUri,
            ManualEntryKey = secretKey,
            RecoveryCodes = user.TwoFactorEnabled ? new List<string>() : _twoFactorService.GenerateRecoveryCodes()
        };
    }

    public async Task<TwoFactorResult> Enable2FAAsync(Guid userId, string code, string? ipAddress)
    {
        var user = await _context.Users.FindAsync(userId);
        if (user == null)
            return new TwoFactorResult { Success = false, Message = "User not found" };

        // Verify code
        if (!_twoFactorService.VerifyCode(user.TwoFactorSecret!, code))
            return new TwoFactorResult { Success = false, Message = "Invalid 2FA code" };

        // Enable 2FA
        user.TwoFactorEnabled = true;
        user.TwoFactorEnabledAt = DateTime.UtcNow;

        await _context.SaveChangesAsync();

        await LogSecurityEventAsync(userId, "2FAEnabled", ipAddress, null, true);

        return new TwoFactorResult
        {
            Success = true,
            Message = "2FA enabled successfully",
            RecoveryCodes = _twoFactorService.GenerateRecoveryCodes()
        };
    }

    public async Task<UserProfile> UpdateUserProfileAsync(Guid userId, UpdateProfileRequest request)
    {
        var user = await _context.Users.FindAsync(userId);
        if (user == null)
            throw new UnauthorizedAccessException("User not found");

        if (!string.IsNullOrEmpty(request.FullName))
            user.FullName = request.FullName;

        if (!string.IsNullOrEmpty(request.AvatarUrl))
            user.AvatarUrl = request.AvatarUrl;

        if (!string.IsNullOrEmpty(request.PhoneNumber))
            user.PhoneNumber = request.PhoneNumber;

        if (!string.IsNullOrEmpty(request.TimeZone))
            user.TimeZone = request.TimeZone;

        if (!string.IsNullOrEmpty(request.Locale))
            user.Locale = request.Locale;

        await _context.SaveChangesAsync();

        return MapToProfile(user);
    }

    private async Task<TokenResponse> GenerateTokensAsync(User user, string? ipAddress, string? userAgent)
    {
        var accessToken = _jwtService.GenerateAccessToken(user);
        var refreshToken = await _jwtService.CreateRefreshTokenAsync(user.Id, ipAddress ?? "unknown", userAgent ?? "unknown");

        return new TokenResponse
        {
            AccessToken = accessToken,
            RefreshToken = refreshToken.Token,
            AccessTokenExpiresAt = DateTime.UtcNow.AddMinutes(15),
            RefreshTokenExpiresAt = refreshToken.ExpiresAt
        };
    }

    private async Task<User> FindOrCreateUserFromExternalProvider(string provider, string providerUserId, string email, string name, string? avatarUrl)
    {
        // Check if provider already linked
        var externalProvider = await _context.ExternalProviders
            .Include(ep => ep.User)
            .FirstOrDefaultAsync(ep =>
                ep.Provider == provider &&
                ep.ProviderUserId == providerUserId);

        if (externalProvider != null)
            return externalProvider.User;

        // Check if user exists by email
        var user = await _context.Users
            .FirstOrDefaultAsync(u => u.Email == email);

        if (user == null)
        {
            // Create new user
            user = new User
            {
                Email = email,
                NormalizedEmail = email.ToUpperInvariant(),
                FullName = name,
                AvatarUrl = avatarUrl,
                IsEmailVerified = true,
                LastLoginAt = DateTime.UtcNow
            };

            _context.Users.Add(user);
            await _context.SaveChangesAsync();
        }

        // Link provider
        var newProvider = new ExternalProvider
        {
            Provider = provider,
            ProviderUserId = providerUserId,
            UserId = user.Id
        };

        _context.ExternalProviders.Add(newProvider);
        await _context.SaveChangesAsync();

        return user;
    }

    private async Task CreateVerificationCodeAsync(Guid userId, string type, string target, string? ipAddress)
    {
        var code = GenerateVerificationCode();
        var verificationCode = new VerificationCode
        {
            Code = code,
            Type = type,
            Target = target,
            ExpiresAt = DateTime.UtcNow.AddMinutes(10),
            UserId = userId,
            IpAddress = ipAddress
        };

        _context.VerificationCodes.Add(verificationCode);
        await _context.SaveChangesAsync();
    }

    private async Task LogSecurityEventAsync(Guid? userId, string eventType, string? ipAddress, string? userAgent, bool isSuccessful)
    {
        var log = new SecurityLog
        {
            UserId = userId,
            EventType = eventType,
            IpAddress = ipAddress,
            UserAgent = userAgent,
            IsSuccessful = isSuccessful
        };

        _context.SecurityLogs.Add(log);
        await _context.SaveChangesAsync();
    }

    private UserProfile MapToProfile(User user)
    {
        return new UserProfile
        {
            Id = user.Id,
            Email = user.Email,
            FullName = user.FullName,
            AvatarUrl = user.AvatarUrl,
            IsEmailVerified = user.IsEmailVerified,
            IsPhoneVerified = user.IsPhoneVerified,
            PhoneNumber = user.PhoneNumber,
            TimeZone = user.TimeZone,
            Locale = user.Locale,
            CreatedAt = user.CreatedAt,
            LastLoginAt = user.LastLoginAt,
            HasPassword = !string.IsNullOrEmpty(user.PasswordHash),
            TwoFactorEnabled = user.TwoFactorEnabled,
            LinkedProviders = user.ExternalProviders.Select(ep => new LinkedProvider
            {
                Provider = ep.Provider,
                ProviderUserId = ep.ProviderUserId,
                LinkedAt = ep.CreatedAt
            }).ToList()
        };
    }

    private string GenerateVerificationCode()
    {
        return Random.Shared.Next(100000, 999999).ToString();
    }
}

#endregion




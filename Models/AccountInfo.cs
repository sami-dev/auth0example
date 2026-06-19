using System.Security.Claims;

namespace Auth0Example.Models;

public record SerializedClaim(string Type, string Value);

public class AccountInfo
{
    public string UserId   { get; set; } = string.Empty;
    public string Name     { get; set; } = string.Empty;
    public string Email    { get; set; } = string.Empty;
    public string? Picture { get; set; }
    public List<SerializedClaim> Claims { get; set; } = new();
    public DateTime AddedAt { get; set; }

    public static AccountInfo FromClaims(IEnumerable<Claim> claims, DateTime addedAt)
    {
        var list = claims.ToList();
        return new AccountInfo
        {
            UserId  = list.FirstOrDefault(c => c.Type == "sub")?.Value ?? "",
            Name    = list.FirstOrDefault(c => c.Type == "name")?.Value ?? "",
            Email   = list.FirstOrDefault(c => c.Type == "email")?.Value ?? "",
            Picture = list.FirstOrDefault(c => c.Type == "picture")?.Value,
            Claims  = list.Select(c => new SerializedClaim(c.Type, c.Value)).ToList(),
            AddedAt = addedAt
        };
    }
}

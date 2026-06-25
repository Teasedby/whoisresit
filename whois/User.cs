namespace whois
{
    /// <summary>
    /// In-memory view of a person assembled from the 3NF schema.
    /// Populated by Database.Get(); consumed by Program.Dump().
    /// </summary>
    public class User
    {
        public string UserID { get; set; }
        public string Surname { get; set; }
        public string Title { get; set; }
        public string Location { get; set; }

        public List<string> Forenames { get; set; } = new();
        public List<string> Positions { get; set; } = new();
        public List<string> Phones { get; set; } = new();
        public List<string> Emails { get; set; } = new();
    }
}

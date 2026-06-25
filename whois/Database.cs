using Microsoft.Data.SqlClient;

namespace whois
{
    /// <summary>
    /// All SQL is confined to this class. The rest of the application speaks
    /// in terms of LoginIDs; this class translates that to UserIDs via the
    /// Login table and handles the joins and transactions the schema needs.
    ///
    /// SQL-injection defence: every user-supplied value is parameterised.
    /// The one place where a column name has to be interpolated (single-string
    /// updates), the column name comes from a static allowlist.
    /// </summary>
    public class Database
    {
        private readonly string _connectionString;

        public Database(string connectionString)
        {
            _connectionString = connectionString;
        }

        // -------------------------------------------------------------------
        //  Field metadata
        // -------------------------------------------------------------------

        public enum FieldKind
        {
            Unknown,        // not a recognised field
            ReadOnly,       // can be read but not written (UserID)
            SingleString,   // column on Person (Surname, Title, Location)
            ForenameList,   // PersonForename
            PositionList,   // PersonPosition
            PhoneList,      // PersonPhone / Phone
            EmailList       // PersonEmail / Email
        }

        // Field-name string (as used by command line and HTTP API) → kind.
        // Note: "location" is lowercase because the HTTP body uses that form;
        // "Location" is also accepted for the static client.
        private static readonly Dictionary<string, FieldKind> Fields = new()
        {
            { "UserID",   FieldKind.ReadOnly     },
            { "Surname",  FieldKind.SingleString },
            { "Title",    FieldKind.SingleString },
            { "Location", FieldKind.SingleString },
            { "location", FieldKind.SingleString },
            { "Fornames", FieldKind.ForenameList },
            { "Position", FieldKind.PositionList },
            { "Phone",    FieldKind.PhoneList    },
            { "Email",    FieldKind.EmailList    },
        };

        // Field → real Person column name. Allowlist used for SQL identifier
        // interpolation in SetField; never a user-supplied string.
        private static readonly Dictionary<string, string> SingleStringColumn = new()
        {
            { "Surname",  "Surname"  },
            { "Title",    "Title"    },
            { "Location", "Location" },
            { "location", "Location" },
        };

        public FieldKind GetFieldKind(string field) =>
            Fields.TryGetValue(field, out var k) ? k : FieldKind.Unknown;

        public bool IsKnownField(string field) =>
            GetFieldKind(field) != FieldKind.Unknown;

        public bool IsWritableField(string field)
        {
            var k = GetFieldKind(field);
            return k != FieldKind.Unknown && k != FieldKind.ReadOnly;
        }

        // -------------------------------------------------------------------
        //  Connection / lookup helpers
        // -------------------------------------------------------------------

        private SqlConnection Open()
        {
            var conn = new SqlConnection(_connectionString);
            conn.Open();
            return conn;
        }

        // Resolve LoginID → UserID. Returns null if the login doesn't exist.
        private static string UserIdFor(SqlConnection conn, SqlTransaction tx, string loginId)
        {
            using var cmd = new SqlCommand(
                "SELECT UserID FROM Login WHERE LoginID = @login", conn, tx);
            cmd.Parameters.AddWithValue("@login", loginId);
            return cmd.ExecuteScalar() as string;
        }

        // -------------------------------------------------------------------
        //  Existence
        // -------------------------------------------------------------------

        public bool LoginExists(string loginId)
        {
            using var conn = Open();
            return UserIdFor(conn, null, loginId) != null;
        }

        // -------------------------------------------------------------------
        //  Read whole record (for the Dump command)
        // -------------------------------------------------------------------

        public User Get(string loginId)
        {
            using var conn = Open();
            string uid = UserIdFor(conn, null, loginId);
            if (uid == null) return null;

            var user = new User { UserID = uid };

            using (var cmd = new SqlCommand(
                "SELECT Surname, Title, Location FROM Person WHERE UserID = @uid", conn))
            {
                cmd.Parameters.AddWithValue("@uid", uid);
                using var r = cmd.ExecuteReader();
                if (r.Read())
                {
                    user.Surname = r["Surname"] as string;
                    user.Title = r["Title"] as string;
                    user.Location = r["Location"] as string;
                }
            }

            user.Forenames = QueryList(conn,
                "SELECT Forename FROM PersonForename WHERE UserID = @uid ORDER BY Seq", uid);
            user.Positions = QueryList(conn,
                "SELECT PositionTitle FROM PersonPosition WHERE UserID = @uid ORDER BY Seq", uid);
            user.Phones = QueryList(conn,
                "SELECT ph.PhoneNumber FROM PersonPhone pp " +
                "JOIN Phone ph ON ph.PhoneID = pp.PhoneID " +
                "WHERE pp.UserID = @uid ORDER BY ph.PhoneNumber", uid);
            user.Emails = QueryList(conn,
                "SELECT e.EmailAddress FROM PersonEmail pe " +
                "JOIN Email e ON e.EmailID = pe.EmailID " +
                "WHERE pe.UserID = @uid ORDER BY e.EmailAddress", uid);

            return user;
        }

        private static List<string> QueryList(SqlConnection conn, string sql, string uid)
        {
            var list = new List<string>();
            using var cmd = new SqlCommand(sql, conn);
            cmd.Parameters.AddWithValue("@uid", uid);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                if (r[0] != DBNull.Value) list.Add((string)r[0]);
            }
            return list;
        }

        // -------------------------------------------------------------------
        //  Read a single field (for the Lookup command and HTTP GET)
        // -------------------------------------------------------------------

        // Returns:
        //   null         — login doesn't exist
        //   empty list   — login exists but field has no value(s)
        //   list of 1+   — values, in defined order for list fields
        public List<string> GetField(string loginId, string field)
        {
            var kind = GetFieldKind(field);
            if (kind == FieldKind.Unknown) return null;

            using var conn = Open();
            string uid = UserIdFor(conn, null, loginId);
            if (uid == null) return null;

            switch (kind)
            {
                case FieldKind.ReadOnly:
                    // UserID is the only read-only field; we already have it.
                    return new List<string> { uid };

                case FieldKind.SingleString:
                    {
                        string column = SingleStringColumn[field];
                        using var cmd = new SqlCommand(
                            $"SELECT {column} FROM Person WHERE UserID = @uid", conn);
                        cmd.Parameters.AddWithValue("@uid", uid);
                        var result = cmd.ExecuteScalar();
                        if (result == null || result == DBNull.Value) return new List<string>();
                        return new List<string> { (string)result };
                    }

                case FieldKind.ForenameList:
                    return QueryList(conn,
                        "SELECT Forename FROM PersonForename WHERE UserID = @uid ORDER BY Seq", uid);

                case FieldKind.PositionList:
                    return QueryList(conn,
                        "SELECT PositionTitle FROM PersonPosition WHERE UserID = @uid ORDER BY Seq", uid);

                case FieldKind.PhoneList:
                    return QueryList(conn,
                        "SELECT ph.PhoneNumber FROM PersonPhone pp " +
                        "JOIN Phone ph ON ph.PhoneID = pp.PhoneID " +
                        "WHERE pp.UserID = @uid ORDER BY ph.PhoneNumber", uid);

                case FieldKind.EmailList:
                    return QueryList(conn,
                        "SELECT e.EmailAddress FROM PersonEmail pe " +
                        "JOIN Email e ON e.EmailID = pe.EmailID " +
                        "WHERE pe.UserID = @uid ORDER BY e.EmailAddress", uid);
            }
            return null;
        }

        // -------------------------------------------------------------------
        //  Write — ensure a login exists (auto-add on first update)
        // -------------------------------------------------------------------

        // If LoginID doesn't exist, create a Person row (using LoginID as a
        // placeholder UserID) and a Login row pointing to it. Returns the
        // UserID either way.
        public string EnsureLoginExists(string loginId)
        {
            using var conn = Open();
            using var tx = conn.BeginTransaction();
            try
            {
                string uid = UserIdFor(conn, tx, loginId);
                if (uid != null) { tx.Commit(); return uid; }

                uid = loginId;
                using (var cmd = new SqlCommand(
                    "IF NOT EXISTS (SELECT 1 FROM Person WHERE UserID = @uid) " +
                    "INSERT INTO Person (UserID) VALUES (@uid)", conn, tx))
                {
                    cmd.Parameters.AddWithValue("@uid", uid);
                    cmd.ExecuteNonQuery();
                }
                using (var cmd = new SqlCommand(
                    "INSERT INTO Login (LoginID, UserID) VALUES (@login, @uid)", conn, tx))
                {
                    cmd.Parameters.AddWithValue("@login", loginId);
                    cmd.Parameters.AddWithValue("@uid", uid);
                    cmd.ExecuteNonQuery();
                }
                tx.Commit();
                return uid;
            }
            catch
            {
                tx.Rollback();
                throw;
            }
        }

        // -------------------------------------------------------------------
        //  Write — set a field value (replace semantics for list fields)
        // -------------------------------------------------------------------

        // Caller must have ensured the login exists. Returns false for
        // unknown or read-only fields, true on a successful write.
        public bool SetField(string loginId, string field, string value)
        {
            var kind = GetFieldKind(field);
            if (kind == FieldKind.Unknown || kind == FieldKind.ReadOnly) return false;

            using var conn = Open();
            using var tx = conn.BeginTransaction();
            try
            {
                string uid = UserIdFor(conn, tx, loginId);
                if (uid == null) { tx.Rollback(); return false; }

                switch (kind)
                {
                    case FieldKind.SingleString:
                        {
                            string column = SingleStringColumn[field];
                            using var cmd = new SqlCommand(
                                $"UPDATE Person SET {column} = @value WHERE UserID = @uid", conn, tx);
                            cmd.Parameters.AddWithValue("@value", value);
                            cmd.Parameters.AddWithValue("@uid", uid);
                            cmd.ExecuteNonQuery();
                            break;
                        }

                    case FieldKind.ForenameList:
                        ReplaceSeqList(conn, tx, uid, value,
                            "DELETE FROM PersonForename WHERE UserID = @uid",
                            "INSERT INTO PersonForename (UserID, Seq, Forename) VALUES (@uid, 1, @value)");
                        break;

                    case FieldKind.PositionList:
                        ReplaceSeqList(conn, tx, uid, value,
                            "DELETE FROM PersonPosition WHERE UserID = @uid",
                            "INSERT INTO PersonPosition (UserID, Seq, PositionTitle) VALUES (@uid, 1, @value)");
                        break;

                    case FieldKind.PhoneList:
                        ReplaceJunctionList(conn, tx, uid, value,
                            "DELETE FROM PersonPhone WHERE UserID = @uid",
                            "INSERT INTO Phone (PhoneNumber) " +
                            "SELECT @value WHERE NOT EXISTS (SELECT 1 FROM Phone WHERE PhoneNumber = @value); " +
                            "SELECT PhoneID FROM Phone WHERE PhoneNumber = @value",
                            "INSERT INTO PersonPhone (UserID, PhoneID) VALUES (@uid, @entityId)");
                        break;

                    case FieldKind.EmailList:
                        ReplaceJunctionList(conn, tx, uid, value,
                            "DELETE FROM PersonEmail WHERE UserID = @uid",
                            "INSERT INTO Email (EmailAddress) " +
                            "SELECT @value WHERE NOT EXISTS (SELECT 1 FROM Email WHERE EmailAddress = @value); " +
                            "SELECT EmailID FROM Email WHERE EmailAddress = @value",
                            "INSERT INTO PersonEmail (UserID, EmailID) VALUES (@uid, @entityId)");
                        break;
                }
                tx.Commit();
                return true;
            }
            catch
            {
                tx.Rollback();
                throw;
            }
        }

        // Replace a sequenced list (Forename, Position) with a single new value at Seq=1.
        private static void ReplaceSeqList(
            SqlConnection conn, SqlTransaction tx,
            string uid, string value,
            string deleteSql, string insertSql)
        {
            using (var del = new SqlCommand(deleteSql, conn, tx))
            {
                del.Parameters.AddWithValue("@uid", uid);
                del.ExecuteNonQuery();
            }
            using (var ins = new SqlCommand(insertSql, conn, tx))
            {
                ins.Parameters.AddWithValue("@uid", uid);
                ins.Parameters.AddWithValue("@value", value);
                ins.ExecuteNonQuery();
            }
        }

        // Replace a junction list (PersonPhone, PersonEmail): remove existing
        // junction rows for this person, ensure the entity row (Phone/Email)
        // exists, insert one new junction row.
        private static void ReplaceJunctionList(
            SqlConnection conn, SqlTransaction tx,
            string uid, string value,
            string deleteJunctionSql, string ensureEntitySql, string insertJunctionSql)
        {
            using (var del = new SqlCommand(deleteJunctionSql, conn, tx))
            {
                del.Parameters.AddWithValue("@uid", uid);
                del.ExecuteNonQuery();
            }

            int entityId;
            using (var ent = new SqlCommand(ensureEntitySql, conn, tx))
            {
                ent.Parameters.AddWithValue("@value", value);
                entityId = (int)ent.ExecuteScalar();
            }

            using (var ins = new SqlCommand(insertJunctionSql, conn, tx))
            {
                ins.Parameters.AddWithValue("@uid", uid);
                ins.Parameters.AddWithValue("@entityId", entityId);
                ins.ExecuteNonQuery();
            }
        }

        // -------------------------------------------------------------------
        //  Delete a person by LoginID. FK cascades remove Logins, list rows,
        //  and junction rows. Phone/Email entities are not removed because
        //  other people may still reference them.
        // -------------------------------------------------------------------

        public void Delete(string loginId)
        {
            using var conn = Open();
            string uid = UserIdFor(conn, null, loginId);
            if (uid == null) return;

            using var cmd = new SqlCommand(
                "DELETE FROM Person WHERE UserID = @uid", conn);
            cmd.Parameters.AddWithValue("@uid", uid);
            cmd.ExecuteNonQuery();
        }
    }
}

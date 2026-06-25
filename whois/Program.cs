using System.Net;
using System.Net.Sockets;
using whois;

bool debug = true;

// SSMS connection: localhost, Windows auth, trust server certificate.
string connectionString =
    @"Server=localhost;Database=whois;Integrated Security=true;TrustServerCertificate=true;";

Database db = new Database(connectionString);

if (args.Length == 0)
{
    Console.WriteLine("Starting Server");
    RunServer();
}
else
{
    for (int i = 0; i < args.Length; i++)
    {
        ProcessCommand(args[i]);
    }
}

// ---------- Server ----------

void RunServer()
{
    TcpListener listener;
    Socket connection;
    NetworkStream socketStream;
    try
    {
        listener = new TcpListener(IPAddress.Any, 443);
        listener.Start();
        while (true)
        {
            if (debug) Console.WriteLine("Server Waiting connection...");
            connection = listener.AcceptSocket();
            connection.SendTimeout = 1000;
            connection.ReceiveTimeout = 1000;
            socketStream = new NetworkStream(connection);
            doRequest(socketStream);
            socketStream.Close();
            connection.Close();
        }
    }
    catch (Exception e)
    {
        Console.WriteLine(e.ToString());
    }
    if (debug) Console.WriteLine("Terminating Server");
}

void doRequest(NetworkStream socketStream)
{
    StreamWriter sw = null;
    StreamReader sr = null;
    try
    {
        sw = new StreamWriter(socketStream);
        sr = new StreamReader(socketStream);

        if (debug) Console.WriteLine("Waiting for input from client...");
        string line = sr.ReadLine();
        Console.WriteLine($"Received Network Command: '{line}'");

        if (line == null)
        {
            if (debug) Console.WriteLine("Ignoring null command");
            return;
        }

        if (line == "POST / HTTP/1.1")
        {
            if (debug) Console.WriteLine("Received an update request");

            int content_length = 0;
            line = sr.ReadLine();
            while (line != "" && line != null)
            {
                if (line.StartsWith("Content-Length: "))
                {
                    content_length = Int32.Parse(line.Substring(16));
                }
                if (debug) Console.WriteLine($"Skipped Header Line: '{line}'");
                line = sr.ReadLine();
            }

            line = "";
            for (int i = 0; i < content_length; i++) line += (char)sr.Read();

            string[] slices = line.Split(new char[] { '&' }, 2);
            if (slices.Length < 2
                || !slices[0].StartsWith("name=")
                || !slices[1].StartsWith("location="))
            {
                sw.WriteLine("HTTP/1.1 400 Bad Request");
                sw.WriteLine("Content-Type: text/plain");
                sw.WriteLine();
                sw.Flush();
                Console.WriteLine($"Unrecognised body: '{line}'");
                return;
            }

            string ID = slices[0].Substring(5);
            string value = slices[1].Substring(9);
            if (debug) Console.WriteLine($"Received an update request for '{ID}' to '{value}'");

            db.EnsureLoginExists(ID);
            db.SetField(ID, "location", value);

            sw.WriteLine("HTTP/1.1 200 OK");
            sw.WriteLine("Content-Type: text/plain");
            sw.WriteLine();
            sw.WriteLine("OK");
            sw.Flush();
            Console.WriteLine($"Performed update on '{ID}'");
        }
        else if (line.StartsWith("GET /?name=") && line.EndsWith(" HTTP/1.1"))
        {
            if (debug) Console.WriteLine("Received a lookup request");

            string[] slices = line.Split(" ");
            string ID = slices[1].Substring(7);

            var results = db.GetField(ID, "location");
            if (results != null)
            {
                string result = results.Count > 0 ? results[0] : "";
                sw.WriteLine("HTTP/1.1 200 OK");
                sw.WriteLine("Content-Type: text/plain");
                sw.WriteLine();
                sw.WriteLine(result);
                sw.Flush();
                Console.WriteLine($"Performed Lookup on '{ID}' returning '{result}'");
            }
            else
            {
                sw.WriteLine("HTTP/1.1 404 Not Found");
                sw.WriteLine("Content-Type: text/plain");
                sw.WriteLine();
                sw.Flush();
                Console.WriteLine($"Performed Lookup on '{ID}' returning '404 Not Found'");
            }
        }
        else
        {
            Console.WriteLine($"Unrecognised command: '{line}'");
            sw.WriteLine("HTTP/1.1 400 Bad Request");
            sw.WriteLine("Content-Type: text/plain");
            sw.WriteLine();
            sw.Flush();
        }
    }
    catch (Exception e)
    {
        Console.WriteLine($"Fault in Request Handling: {e.ToString()}");
    }
    finally
    {
        sw?.Close();
        sr?.Close();
    }
}

// ---------- Static client ----------

void ProcessCommand(string command)
{
    if (debug) Console.WriteLine($"\nCommand: {command}");
    try
    {
        string[] slice = command.Split(new char[] { '?' }, 2);
        string ID = slice[0];
        string operation = null;
        string field = null;
        string update = null;

        if (slice.Length == 2)
        {
            operation = slice[1];
            if (operation == "")
            {
                Delete(ID);
                return;
            }
            string[] pieces = operation.Split(new char[] { '=' }, 2);
            field = pieces[0];
            if (pieces.Length == 2) update = pieces[1];
        }

        if (debug) Console.Write($"Operation on ID '{ID}'");

        // For dump or lookup, the login must exist.
        if ((operation == null || update == null) && !db.LoginExists(ID))
        {
            Console.WriteLine($"User '{ID}' not known");
            return;
        }

        if (operation == null) Dump(ID);
        else if (update == null) Lookup(ID, field);
        else Update(ID, field, update);
    }
    catch (Exception e)
    {
        Console.WriteLine($"Fault in Command Processing: {e.ToString()}");
    }
}

void Dump(string loginId)
{
    if (debug) Console.WriteLine(" output all fields");

    var u = db.Get(loginId);
    if (u == null) { Console.WriteLine($"User '{loginId}' not known"); return; }

    // Spec example order: UserID, Surname, Fornames, Title, Position, Phone, Email, location.
    // Fornames are space-joined (matches the spec example exactly).
    // Other list fields print one line per value with the field name repeated.
    Console.WriteLine($"UserID={u.UserID}");
    if (u.Surname != null) Console.WriteLine($"Surname={u.Surname}");
    if (u.Forenames.Count > 0)
        Console.WriteLine($"Fornames={string.Join(" ", u.Forenames)}");
    if (u.Title != null) Console.WriteLine($"Title={u.Title}");
    foreach (var p in u.Positions) Console.WriteLine($"Position={p}");
    foreach (var p in u.Phones) Console.WriteLine($"Phone={p}");
    foreach (var e in u.Emails) Console.WriteLine($"Email={e}");
    if (u.Location != null) Console.WriteLine($"location={u.Location}");
}

void Lookup(string loginId, string field)
{
    if (debug) Console.WriteLine($" lookup field '{field}'");

    if (!db.IsKnownField(field))
    {
        Console.WriteLine($"Unknown field name: '{field}'");
        return;
    }

    var values = db.GetField(loginId, field);
    if (values == null) { Console.WriteLine($"User '{loginId}' not known"); return; }

    // One value per line (per project convention for list fields).
    foreach (var v in values) Console.WriteLine(v);
}

void Update(string loginId, string field, string newValue)
{
    if (debug) Console.WriteLine($" update field '{field}' to '{newValue}'");

    if (!db.IsKnownField(field))
    {
        Console.WriteLine($"Unknown field name: '{field}'");
        return;
    }
    if (!db.IsWritableField(field))
    {
        Console.WriteLine($"Field '{field}' is read-only");
        return;
    }

    db.EnsureLoginExists(loginId);
    db.SetField(loginId, field, newValue);
    Console.WriteLine("OK");
}

void Delete(string loginId)
{
    if (debug) Console.WriteLine($"Delete record '{loginId}' from DataBase");

    if (!db.LoginExists(loginId))
    {
        Console.WriteLine($"User '{loginId}' not known");
        return;
    }
    db.Delete(loginId);
    Console.WriteLine("OK");
}

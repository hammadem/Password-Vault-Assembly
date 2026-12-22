const API = "/api";

function getToken() {
    return sessionStorage.getItem("vaultToken");
}

async function request(url, method = "GET", data = null) {

    const headers = {
        "Content-Type": "application/json"
    };

    if (getToken()) {
        headers["X-Session-Token"] = getToken();
    }

    const options = {
        method,
        headers
    };

    if (data !== null) {
        options.body = JSON.stringify(data);
    }

    const response = await fetch(API + url, options);

    const result = await response.json();

    if (response.status === 401) {
        sessionStorage.removeItem("vaultToken");

        if (location.pathname.endsWith("dashboard.html")) {
            location.href = "index.html";
        }
    }

    return result;
}


// LOGIN PAGE

const loginForm = document.getElementById("loginForm");

if (loginForm) {

    const message = document.getElementById("message");
    const attemptInfo = document.getElementById("attemptInfo");
    const loginButton = document.getElementById("loginButton");

    let busy = false;

    loginForm.addEventListener("submit", async function(event) {

        event.preventDefault();

        if (busy) return;

        busy = true;
        loginButton.disabled = true;

        message.textContent = "Checking credentials...";
        message.style.color = "#94a3b8";

        try {

            const password =
                document.getElementById("masterPassword").value;

            const result = await request("/login", "POST", {
                password: password
            });

            if (result.success) {

                sessionStorage.setItem("vaultToken", result.token);

                message.textContent = "Authentication successful!";
                message.style.color = "#22c55e";

                setTimeout(() => {
                    location.href = "dashboard.html";
                }, 500);

            } else {

                message.textContent = result.message;
                message.style.color = "#ef4444";

                if (result.locked) {

                    attemptInfo.textContent = "Vault locked.";

                } else if (Number.isInteger(result.remaining)) {

                    attemptInfo.textContent =
                        result.remaining + " attempts remaining.";

                }

                document.getElementById("masterPassword").value = "";

            }

        } catch (error) {

            message.textContent = "Cannot connect to server.";
            message.style.color = "#ef4444";

        } finally {

            busy = false;

            if (!attemptInfo.textContent.includes("Vault locked")) {
                loginButton.disabled = false;
            }

        }

    });

}


// DASHBOARD PAGE

if (location.pathname.endsWith("dashboard.html")) {

    const token = getToken();

    if (!token) {
        location.replace("index.html");
    }

    const sections = document.querySelectorAll(".page-section");
    const navButtons = document.querySelectorAll("[data-section]");
    const pageTitle = document.getElementById("pageTitle");

    const titles = {
        overview: "Dashboard",
        add: "Add New Account",
        vault: "Saved Credentials",
        security: "Encryption Details",
        team: "Project Team"
    };

    function showSection(sectionName) {

        sections.forEach(section => {
            section.classList.toggle(
                "hidden",
                section.id !== sectionName
            );
        });

        document.querySelectorAll(".nav-btn").forEach(button => {
            button.classList.toggle(
                "active",
                button.dataset.section === sectionName
            );
        });

        pageTitle.textContent = titles[sectionName];

        if (sectionName === "vault" || sectionName === "overview") {
            loadEntries();
        }
    }

    navButtons.forEach(button => {
        button.addEventListener("click", () => {
            showSection(button.dataset.section);
        });
    });


    // ADD ENTRY

    const addForm = document.getElementById("addForm");

    addForm.addEventListener("submit", async function(event) {

        event.preventDefault();

        const name = document.getElementById("accountName").value.trim();
        const password = document.getElementById("accountPassword").value;

        const result = await request("/add", "POST", {
            name: name,
            password: password
        });

        const message = document.getElementById("addMessage");

        message.textContent = result.message;
        message.style.color = result.success ? "#22c55e" : "#ef4444";

        if (result.success) {

            addForm.reset();
            loadEntries();

        }

    });


    // VIEW ENTRIES

    async function loadEntries() {

        try {

            const result = await request("/view");

            if (!result.success) return;

            document.getElementById("totalAccounts").textContent =
                result.total + "/" + result.maximum;

            const table = document.getElementById("entriesTable");

            table.replaceChildren();

            if (result.entries.length === 0) {

                const row = document.createElement("tr");
                const cell = document.createElement("td");

                cell.colSpan = 5;
                cell.textContent = "No accounts saved yet.";

                row.appendChild(cell);
                table.appendChild(row);

                return;
            }

            result.entries.forEach(entry => {

                const row = document.createElement("tr");

                function addCell(value, className = "") {

                    const cell = document.createElement("td");
                    cell.textContent = value;

                    if (className) {
                        cell.className = className;
                    }

                    row.appendChild(cell);

                    return cell;
                }

                addCell(entry.id + 1);
                addCell(entry.name);

                const passwordCell = addCell("");
                const passwordText = document.createElement("span");
                passwordText.textContent = "••••••••";
                passwordCell.appendChild(passwordText);

                const showButton = document.createElement("button");

                showButton.textContent = "Show";
                showButton.className = "password-btn";

                let visible = false;

                showButton.addEventListener("click", () => {

                    visible = !visible;

                    passwordText.textContent =
                        visible ? entry.password : "••••••••";

                    showButton.textContent =
                        visible ? "Hide" : "Show";

                });

                passwordCell.appendChild(document.createTextNode(" "));
                passwordCell.appendChild(showButton);

                const cipher = entry.cipher
                    .map(value => value.toString(16).padStart(2, "0"))
                    .join(" ").toUpperCase();

                addCell(cipher, "cipher-value");

                const actionCell = addCell("");

                const deleteButton = document.createElement("button");

                deleteButton.textContent = "Delete";
                deleteButton.className = "delete-btn";

                deleteButton.addEventListener("click", async () => {

                    if (!confirm("Delete " + entry.name + "?")) return;

                    const response = await request("/delete", "POST", {
                        index: entry.id
                    });

                    document.getElementById("vaultMessage").textContent =
                        response.message;

                    await loadEntries();

                });

                actionCell.appendChild(deleteButton);

                table.appendChild(row);

            });

        } catch (error) {

            console.error("Unable to load vault entries:", error);

        }

    }


    document.getElementById("refreshButton").addEventListener(
        "click",
        loadEntries
    );


    // LOGOUT

    document.getElementById("logoutButton").addEventListener(
        "click",
        async () => {

            if (!confirm("Are you sure you want to logout?")) return;

            try {
                await request("/logout", "POST", {});
            } finally {
                sessionStorage.removeItem("vaultToken");
                location.replace("index.html");
            }

        }
    );


    // INITIALIZE

    showSection("overview");

}
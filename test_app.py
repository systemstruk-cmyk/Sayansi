"""Run with:  python -m unittest test_app -v

Each run uses a fresh temporary database and upload folder, so nothing in your real data is touched.
"""
import io
import os
import re
import shutil
import tempfile
import unittest

TMP = tempfile.mkdtemp(prefix="sayansi-test-")
os.environ["SAYANSI_DB"] = os.path.join(TMP, "test.db")
os.environ["SAYANSI_UPLOADS"] = os.path.join(TMP, "uploads")
os.environ["SAYANSI_SECRET"] = "test-secret"

import app as site  # noqa: E402  (must come after the environment is set)

BASE = os.path.dirname(os.path.abspath(__file__))


def read_file(*parts):
    with open(os.path.join(BASE, *parts), encoding="utf-8") as fh:
        return fh.read()


class SiteTests(unittest.TestCase):
    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(TMP, ignore_errors=True)

    def setUp(self):
        self.client = site.app.test_client()
        site.app.config["TESTING"] = True

    def new_client(self):
        return site.app.test_client()

    def signup(self, client, name, email, role="learner", password="secret1"):
        return client.post("/api/signup", json={"name": name, "email": email, "password": password, "role": role})

    # ----- Accounts -----

    def test_signup_creates_account_and_signs_in(self):
        r = self.signup(self.new_client(), "Ada Learner", "ada@example.com")
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.get_json()["user"]["role"], "learner")

    def test_duplicate_email_is_rejected_case_insensitively(self):
        c = self.new_client()
        self.signup(c, "Dup One", "dup@example.com")
        r = self.signup(self.new_client(), "Dup Two", "DUP@example.com")
        self.assertEqual(r.status_code, 409)

    def test_signup_validation(self):
        c = self.new_client()
        self.assertEqual(self.signup(c, "A", "a@example.com").status_code, 400)          # name too short
        self.assertEqual(self.signup(c, "Bad Email", "not-an-email").status_code, 400)    # bad email
        self.assertEqual(self.signup(c, "Short Pass", "sp@example.com", password="123").status_code, 400)
        self.assertEqual(self.signup(c, "Bad Role", "role@example.com", role="admin").status_code, 400)

    def test_login_success_and_failure(self):
        self.signup(self.new_client(), "Login User", "login@example.com", password="goodpass")
        c = self.new_client()
        bad = c.post("/api/login", json={"email": "login@example.com", "password": "wrong"})
        self.assertEqual(bad.status_code, 401)
        good = c.post("/api/login", json={"email": "login@example.com", "password": "goodpass"})
        self.assertEqual(good.status_code, 200)
        me = c.get("/api/me").get_json()
        self.assertEqual(me["user"]["email"], "login@example.com")

    def test_me_is_null_when_signed_out(self):
        self.assertIsNone(self.new_client().get("/api/me").get_json()["user"])

    def test_logout_ends_session(self):
        c = self.new_client()
        self.signup(c, "Out User", "out@example.com")
        c.post("/api/logout")
        self.assertEqual(c.get("/api/lessons").status_code, 401)

    def test_protected_api_requires_sign_in(self):
        self.assertEqual(self.new_client().get("/api/lessons").status_code, 401)
        self.assertEqual(self.new_client().get("/api/stats").status_code, 401)

    def test_uploads_require_sign_in(self):
        self.assertEqual(self.new_client().get("/uploads/anything.pdf").status_code, 401)

    # ----- Lessons and permissions -----

    def make_teacher(self, email, name="Teacher One"):
        c = self.new_client()
        self.signup(c, name, email, role="teacher")
        return c

    def make_learner(self, email, name="Learner One"):
        c = self.new_client()
        self.signup(c, name, email, role="learner")
        return c

    def test_learner_cannot_publish(self):
        learner = self.make_learner("l1@example.com")
        r = learner.post("/api/lessons", data={"title": "Nope", "subject": "Physics", "body": "x"})
        self.assertEqual(r.status_code, 403)

    def test_teacher_publishes_text_lesson_and_learner_sees_it_without_answer(self):
        teacher = self.make_teacher("t1@example.com")
        r = teacher.post("/api/lessons", data={
            "title": "Forces", "subject": "Physics", "body": "A force pushes or pulls.",
            "question": "What is a force?", "options": "A push or pull\nA colour", "correct": "0",
        })
        self.assertEqual(r.status_code, 201)
        lesson = r.get_json()["lesson"]
        self.assertTrue(lesson["mine"])
        learner = self.make_learner("l2@example.com")
        listed = learner.get("/api/lessons").get_json()["lessons"]
        match = [l for l in listed if l["title"] == "Forces"][0]
        self.assertFalse(match["mine"])
        self.assertNotIn("correct", match)  # the answer key must not leak to learners

    def test_lesson_needs_some_material(self):
        teacher = self.make_teacher("t2@example.com")
        r = teacher.post("/api/lessons", data={"title": "Empty", "subject": "Physics"})
        self.assertEqual(r.status_code, 400)

    def test_lesson_rejects_unknown_subject_and_bad_links(self):
        teacher = self.make_teacher("t3@example.com")
        self.assertEqual(teacher.post("/api/lessons", data={
            "title": "X", "subject": "Art", "body": "x"}).status_code, 400)
        r = teacher.post("/api/lessons", data={
            "title": "X", "subject": "Physics", "video_url": "javascript:alert(1)"})
        self.assertEqual(r.status_code, 400)

    def test_question_needs_valid_correct_answer(self):
        teacher = self.make_teacher("t4@example.com")
        r = teacher.post("/api/lessons", data={
            "title": "Q", "subject": "Physics", "body": "x",
            "question": "Pick one", "options": "only one", "correct": "0"})
        self.assertEqual(r.status_code, 400)
        r = teacher.post("/api/lessons", data={
            "title": "Q", "subject": "Physics", "body": "x",
            "question": "Pick one", "options": "a\nb", "correct": "5"})
        self.assertEqual(r.status_code, 400)

    def test_upload_type_is_checked(self):
        teacher = self.make_teacher("t5@example.com")
        r = teacher.post("/api/lessons", data={
            "title": "Bad file", "subject": "Physics",
            "doc_file": (io.BytesIO(b"MZ"), "virus.exe")})
        self.assertEqual(r.status_code, 400)

    def test_pdf_upload_is_stored_and_downloadable_by_signed_in_users(self):
        teacher = self.make_teacher("t6@example.com")
        r = teacher.post("/api/lessons", data={
            "title": "With PDF", "subject": "Biology",
            "doc_file": (io.BytesIO(b"%PDF-1.4 test"), "Cells notes.pdf")})
        self.assertEqual(r.status_code, 201)
        doc = r.get_json()["lesson"]["doc"]
        self.assertTrue(doc.startswith("/uploads/"))
        self.assertEqual(r.get_json()["lesson"]["docName"], "Cells_notes.pdf")
        learner = self.make_learner("l3@example.com")
        dl = learner.get(doc)
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.data, b"%PDF-1.4 test")
        dl.close()

    def test_only_the_owner_can_remove_a_lesson(self):
        owner = self.make_teacher("owner@example.com")
        other = self.make_teacher("other@example.com", name="Other Teacher")
        lid = owner.post("/api/lessons", data={"title": "Mine", "subject": "Chemistry", "body": "x"}).get_json()["lesson"]["id"]
        self.assertEqual(other.delete(f"/api/lessons/{lid}").status_code, 403)
        self.assertEqual(owner.delete(f"/api/lessons/{lid}").status_code, 200)
        self.assertEqual(owner.delete(f"/api/lessons/{lid}").status_code, 404)

    # ----- Practice, completion and stats -----

    def test_answers_are_scored_and_counted(self):
        teacher = self.make_teacher("t7@example.com")
        lid = teacher.post("/api/lessons", data={
            "title": "Speed", "subject": "Physics", "body": "x",
            "question": "Speed formula?", "options": "d x t\nd / t\nt / d", "correct": "1",
        }).get_json()["lesson"]["id"]
        learner = self.make_learner("l4@example.com", name="Scorer")
        wrong = learner.post(f"/api/lessons/{lid}/answer", json={"choice": 0}).get_json()
        right = learner.post(f"/api/lessons/{lid}/answer", json={"choice": 1}).get_json()
        self.assertFalse(wrong["correct"])
        self.assertTrue(right["correct"])
        self.assertEqual(right["answer"], 1)
        stats = learner.get("/api/stats").get_json()["stats"]
        self.assertEqual(stats["attempts"], 2)
        self.assertEqual(stats["avg_score"], 50)

    def test_answer_out_of_range_is_rejected(self):
        teacher = self.make_teacher("t8@example.com")
        lid = teacher.post("/api/lessons", data={
            "title": "Range", "subject": "Physics", "body": "x",
            "question": "Pick", "options": "a\nb", "correct": "0"}).get_json()["lesson"]["id"]
        learner = self.make_learner("l5@example.com")
        self.assertEqual(learner.post(f"/api/lessons/{lid}/answer", json={"choice": 9}).status_code, 400)

    def test_complete_is_idempotent_and_shows_in_stats(self):
        teacher = self.make_teacher("t9@example.com")
        lid = teacher.post("/api/lessons", data={"title": "Done", "subject": "Biology", "body": "x"}).get_json()["lesson"]["id"]
        learner = self.make_learner("l6@example.com")
        learner.post(f"/api/lessons/{lid}/complete")
        learner.post(f"/api/lessons/{lid}/complete")
        listed = learner.get("/api/lessons").get_json()["lessons"]
        self.assertTrue([l for l in listed if l["id"] == lid][0]["done"])
        self.assertEqual(learner.get("/api/stats").get_json()["stats"]["completed"], 1)
        teacher_stats = teacher.get("/api/stats").get_json()["stats"]
        self.assertGreaterEqual(teacher_stats["completions"], 1)
        self.assertGreaterEqual(teacher_stats["learners"], 1)

    def test_learner_cannot_answer_for_missing_lesson(self):
        learner = self.make_learner("l7@example.com")
        self.assertEqual(learner.post("/api/lessons/99999/complete").status_code, 404)

    def test_learner_cannot_use_teacher_only_endpoints(self):
        learner = self.make_learner("l8@example.com")
        self.assertEqual(learner.delete("/api/lessons/1").status_code, 403)

    # ----- Front end and HTML must agree -----

    def test_page_serves_and_static_assets_exist(self):
        self.assertEqual(site.app.test_client().get("/").status_code, 200)
        for rel in ("static/app.js", "static/style.css"):
            self.assertTrue(os.path.exists(os.path.join(BASE, rel)), rel)

    def test_every_element_id_used_by_the_script_exists_in_the_page(self):
        html = read_file("templates", "index.html")
        js = read_file("static", "app.js")
        html_ids = set(re.findall(r'id="([^"]+)"', html))
        used = set(re.findall(r'\$\("([^"]+)"\)', js))
        used |= set(re.findall(r'getElementById\("([^"]+)"\)', js))
        # Ids built at runtime from prefixes, e.g. "v-" + view and "fb-" + id.
        dynamic = {"v-home", "v-signin", "v-dashboard", "v-classroom"}
        missing = sorted(i for i in used if i not in html_ids and i not in dynamic and not i.startswith("fb-"))
        self.assertEqual(missing, [], "ids used by app.js but missing from index.html")

    def test_form_field_names_match_backend(self):
        html = read_file("templates", "index.html")
        form_names = set(re.findall(r'name="([a-z_]+)"', html)) - {"role"}
        backend_fields = {"title", "subject", "body", "video_url", "audio_url", "video_file",
                          "audio_file", "doc_file", "question", "options", "correct"}
        self.assertTrue(backend_fields <= form_names, backend_fields - form_names)


if __name__ == "__main__":
    unittest.main()

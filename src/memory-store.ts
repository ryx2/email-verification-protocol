import type { EmailChallenge, VerificationStore, VerificationUser } from "./protocol.js";

export class InMemoryVerificationStore implements VerificationStore {
  private usersById = new Map<string, VerificationUser>();
  private userIdByEmail = new Map<string, string>();
  private challengesByHash = new Map<string, EmailChallenge>();

  async upsertUser(input: { email: string; domain: string; org: string }): Promise<VerificationUser> {
    const existingId = this.userIdByEmail.get(input.email);
    if (existingId) {
      const existing = this.usersById.get(existingId)!;
      const updated = { ...existing, domain: input.domain, org: input.org };
      this.usersById.set(existing.id, updated);
      return updated;
    }

    const user: VerificationUser = {
      id: crypto.randomUUID(),
      email: input.email,
      domain: input.domain,
      org: input.org,
      verified: false,
      createdAt: new Date(),
    };
    this.usersById.set(user.id, user);
    this.userIdByEmail.set(user.email, user.id);
    return user;
  }

  async findUserById(id: string): Promise<VerificationUser | null> {
    return this.usersById.get(id) ?? null;
  }

  async findLiveChallengeByUserId(userId: string, now: Date): Promise<EmailChallenge | null> {
    for (const challenge of this.challengesByHash.values()) {
      if (challenge.userId === userId && !challenge.consumedAt && challenge.expiresAt > now) return challenge;
    }
    return null;
  }

  async findLiveChallengeByHash(hash: string, now: Date): Promise<EmailChallenge | null> {
    const challenge = this.challengesByHash.get(hash);
    if (!challenge || challenge.consumedAt || challenge.expiresAt <= now) return null;
    return challenge;
  }

  async insertChallenge(challenge: EmailChallenge): Promise<void> {
    this.challengesByHash.set(challenge.hash, challenge);
  }

  async consumeChallenge(hash: string, now: Date): Promise<boolean> {
    const challenge = this.challengesByHash.get(hash);
    if (!challenge || challenge.consumedAt || challenge.expiresAt <= now) return false;
    this.challengesByHash.set(hash, { ...challenge, consumedAt: now });
    return true;
  }

  async markUserVerified(userId: string): Promise<VerificationUser | null> {
    const user = this.usersById.get(userId);
    if (!user) return null;
    const verified = { ...user, verified: true };
    this.usersById.set(userId, verified);
    return verified;
  }
}


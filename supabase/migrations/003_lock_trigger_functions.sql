-- =============================================================================
-- Follow-up to 002_lock_columns_indexes_rls.sql
--
-- Where to run:
--   Supabase Dashboard → SQL Editor → New query → paste this whole file → Run
--
-- Closes the security advisor warnings from the first two migrations:
--   * set_updated_at gets a fixed search_path.
--   * handle_new_user stays a trigger for sign-up. anon and authenticated
--     cannot call it through the API. supabase_auth_admin still can.
--   * touch_chat_room_on_message stays a trigger for new messages.
--     Only signed-in users can execute it, because their insert fires it.
-- =============================================================================

create or replace function public.set_updated_at()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

revoke all on function public.handle_new_user() from public, anon, authenticated;
grant execute on function public.handle_new_user() to supabase_auth_admin;

revoke all on function public.touch_chat_room_on_message() from public, anon;
grant execute on function public.touch_chat_room_on_message() to authenticated;

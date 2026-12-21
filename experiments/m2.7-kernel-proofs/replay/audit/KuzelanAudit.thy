theory KuzelanAudit
imports "InfoFlowC.InfoFlowC_Image_Toplevel"
begin

(* Resolve the actual locale theorems in the completed upstream session.
   A proof of these implications does not discharge their premises. *)
ML_val \<open>
  val results = @{thms kernel_m.seL4_fastpath_refinement
                        kernel_m.true_fp_refinement
                        Syscall_AC.call_kernel_integrity
                        Syscall_AC.call_kernel_pas_refined
                        valid_initial_state_C.xnonleakage_C}
  val _ = if length results = 5 andalso not (Thm_Deps.has_skip_proof results)
          then () else error "Missing theorem or skipped proof"
\<close>

end
